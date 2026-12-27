























#include "vm_devirt.h"
#include "smtengine.h"

#ifdef HAVE_Z3
#include <z3.h>
#endif


enum { FL_CF = 0, FL_ZF, FL_SF, FL_OF, FL_PF, FL_AF };

typedef struct SymByte {
    struct SymByte *next;
    DWORD64 addr;
#ifdef HAVE_Z3
    Z3_ast  expr;
#endif
    BYTE    val;
} SymByte;

typedef struct SymPage {
    struct SymPage *next;
    DWORD64 base;
    int     filled;
    BYTE    data[4096];
} SymPage;

typedef struct {
    int   sym;
    DWORD64 conc;
#ifdef HAVE_Z3
    Z3_ast expr;
#endif
} SymVal;

struct VmSymState {
    SymVal  reg[16];

    int     fl_sym[6];
    BYTE    fl_conc[6];
#ifdef HAVE_Z3
    Z3_ast  fl_expr[6];
    Z3_context ctx;
    int     ctx_owned;
    Z3_sort  bv8, bv64;
    Z3_ast   mem_arr;
    int      mem_stores;
#endif

    struct {
        DWORD64 addr;
        DWORD64 val;
        int     size;
        int     addr_sym;
        int     val_sym;
        int     addr_deps;

        int     val_deps;
    } wr[512];
    int     wr_count;
    struct {
        DWORD64 addr;
        DWORD64 val;
        int     size;
        int     addr_sym;
    } ldr[512];
    int     ldr_count;
    int     rd_addr_sym;
    int     st_addr_sym;

    SymVal  jump;
    int     have_jump;
    int     stopped;
    int     diverged;
    char    stop_reason[160];
    VmsxReadMem rd;
    void    *rd_ud;
    SymPage *pages;
    SymByte *shadow;
#ifdef HAVE_Z3
    Z3_ast   seed_expr[16];
#endif
    int     seeds[16];

    void   *branch_cb;
    void   *branch_ud;
    void   *last_seed_ast;
    int     cb_stop;
};



static SymPage *sx_page(VmSymState *S, DWORD64 addr, int create)
{
    DWORD64 base = addr & ~0xFFFULL;
    for (SymPage *p = S->pages; p; p = p->next)
        if (p->base == base) return p;
    if (!create) return NULL;
    SymPage *p = (SymPage *)calloc(1, sizeof(SymPage));
    if (!p) return NULL;
    p->base = base;
    p->next = S->pages;
    S->pages = p;
    return p;
}

static int sx_mem_read_raw(VmSymState *S, DWORD64 addr, BYTE *buf, int n)
{
    if (S->rd)
        return S->rd(S->rd_ud, addr, buf, n);
    return 0;
}


static int sx_mem_read(VmSymState *S, DWORD64 addr, BYTE *buf, int n)
{
    int done = 0;
    while (done < n) {
        SymPage *p = sx_page(S, addr + done, 1);
        if (!p) return 0;
        int off = (int)((addr + done) & 0xFFF);
        int chunk = 4096 - off;
        if (chunk > n - done) chunk = n - done;
        if (!p->filled) {



            p->filled = 1;
            static BYTE tmp[4096];
            if (sx_mem_read_raw(S, addr & ~0xFFFULL, tmp, 4096))
                memcpy(p->data, tmp, 4096);
        }
        memcpy(buf + done, p->data + off, (size_t)chunk);
        done += chunk;
    }
    return 1;
}

static void sx_mem_write_raw(VmSymState *S, DWORD64 addr, const BYTE *buf, int n)
{
    int done = 0;
    while (done < n) {
        SymPage *p = sx_page(S, addr + done, 1);
        if (!p) return;
        int off = (int)((addr + done) & 0xFFF);
        int chunk = 4096 - off;
        if (chunk > n - done) chunk = n - done;


        if (!p->filled) {
            p->filled = 1;
            static BYTE tmp[4096];
            if (sx_mem_read_raw(S, (addr + done) & ~0xFFFULL, tmp, 4096))
                memcpy(p->data, tmp, 4096);
        }
        memcpy(p->data + off, buf + done, (size_t)chunk);
        done += chunk;
    }
}

static void sx_set_conc(VmSymState *S, SymVal *v, DWORD64 x)
{
    (void)S;
    v->sym = 0;
#ifdef HAVE_Z3
    v->expr = NULL;
#endif
    v->conc = x;
}

#ifdef HAVE_Z3

static Z3_ast sx_mk_num64(VmSymState *S, DWORD64 v)
{
    return Z3_mk_unsigned_int64(S->ctx, v, S->bv64);
}

static Z3_ast sx_mk_num8(VmSymState *S, BYTE v)
{
    return Z3_mk_unsigned_int64(S->ctx, v, S->bv8);
}

static Z3_ast sx_val_expr(VmSymState *S, SymVal *v)
{
#ifdef HAVE_Z3
    /* a symbolic value with a lost expression degrades to its concrete
       value instead of poisoning downstream ASTs with NULL */
    if (v->sym && !v->expr) return sx_mk_num64(S, v->conc);
    if (!v->sym) return sx_mk_num64(S, v->conc);
    return v->expr;
#else
    if (!v->sym) return NULL;
    return v->expr;
#endif
}

static void sx_set_expr(VmSymState *S, SymVal *v, Z3_ast e)
{
#ifdef HAVE_Z3
    if (!e) {
        /* expression construction failed (corrupt upstream AST): degrade
           this value to concrete instead of crashing Z3 later */
        v->sym = 0;
        v->expr = NULL;
        return;
    }
#endif
    v->sym = 1;
    Z3_ast s = Z3_simplify(S->ctx, e);
    int64_t conc64 = 0;
    if (Z3_get_numeral_int64(S->ctx, s, &conc64))
        v->conc = (DWORD64)conc64;


    v->expr = s;
}


static int sx_depends(Z3_context c, Z3_ast a, Z3_ast seed)
{
    if (!a || !seed) return 0;
    if (a == seed) return 1;
    switch (Z3_get_ast_kind(c, a)) {
    case Z3_APP_AST: {
        Z3_app app = Z3_to_app(c, a);
        unsigned n = Z3_get_app_num_args(c, app);
        for (unsigned i = 0; i < n; i++)
            if (sx_depends(c, Z3_get_app_arg(c, app, i), seed)) return 1;
        return 0;
    }
    default:
        return 0;
    }
}

static Z3_ast sx_extract(VmSymState *S, Z3_ast e, int hi, int lo)
{
    /* never feed Z3 a corrupt/wrong-sort expression: after an upstream API
       error `e` can be garbage, and Z3_mk_extract would crash the process */
    if (!e) return NULL;
    Z3_sort s = Z3_get_sort(S->ctx, e);
    if (Z3_get_sort_kind(S->ctx, s) != Z3_BV_SORT) return NULL;
    unsigned w = Z3_get_bv_sort_size(S->ctx, s);
    if ((int)w == hi + 1 && lo == 0) return e;
    if ((int)w <= hi) return NULL;
    return Z3_mk_extract(S->ctx, hi, lo, e);
}

static Z3_ast sx_zext64(VmSymState *S, Z3_ast e, int size)
{
    if (size == 8) return e;
    Z3_ast lo8 = sx_extract(S, e, 8 * size - 1, 0);
    if (!lo8) return NULL;
    return Z3_mk_zero_ext(S->ctx, 64 - 8 * size, lo8);
}

static Z3_ast sx_sext64(VmSymState *S, Z3_ast e, int size)
{
    if (size == 8) return e;
    Z3_ast lo8 = sx_extract(S, e, 8 * size - 1, 0);
    if (!lo8) return NULL;
    return Z3_mk_sign_ext(S->ctx, 64 - 8 * size, lo8);
}

static Z3_ast sx_trunc(VmSymState *S, Z3_ast e, int size)
{
    if (size == 8) return e;
    return sx_extract(S, e, 8 * size - 1, 0);
}

#endif



static void sx_fl_conc_set(VmSymState *S, int f, int v)
{
    S->fl_sym[f] = 0;
#ifdef HAVE_Z3
    S->fl_expr[f] = NULL;
#endif
    S->fl_conc[f] = (BYTE)(v ? 1 : 0);
}

#ifdef HAVE_Z3
static void sx_fl_expr_set(VmSymState *S, int f, Z3_ast e)
{
    if (!e) { S->fl_sym[f] = 0; return; }
    Z3_ast s = Z3_simplify(S->ctx, e);

    Z3_app app = Z3_to_app(S->ctx, s);
    Z3_func_decl d = Z3_get_app_decl(S->ctx, app);
    Z3_decl_kind dk = Z3_get_decl_kind(S->ctx, d);
    if ((dk == Z3_OP_TRUE || dk == Z3_OP_FALSE) && Z3_get_app_num_args(S->ctx, app) == 0) {
        S->fl_sym[f] = 0;
        S->fl_expr[f] = NULL;
        S->fl_conc[f] = (BYTE)(dk == Z3_OP_TRUE ? 1 : 0);
        return;
    }
    S->fl_sym[f] = 1;
    S->fl_expr[f] = s;
}
#endif

static int sx_parity(BYTE b)
{
    int p = 0;
    for (int i = 0; i < 8; i++) p ^= (b >> i) & 1;
    return !p;
}

void vmsx_set_eflags(VmSymState *S, unsigned int eflags)
{
    sx_fl_conc_set(S, FL_CF, eflags & 1);
    sx_fl_conc_set(S, FL_PF, (eflags >> 2) & 1);
    sx_fl_conc_set(S, FL_AF, (eflags >> 4) & 1);
    sx_fl_conc_set(S, FL_ZF, (eflags >> 6) & 1);
    sx_fl_conc_set(S, FL_SF, (eflags >> 7) & 1);
    sx_fl_conc_set(S, FL_OF, (eflags >> 11) & 1);
}

unsigned int vmsx_eflags(VmSymState *S)
{
    unsigned int e = 0x2;
    if (S->fl_conc[FL_CF]) e |= 1;
    if (S->fl_conc[FL_PF]) e |= 4;
    if (S->fl_conc[FL_AF]) e |= 0x10;
    if (S->fl_conc[FL_ZF]) e |= 0x40;
    if (S->fl_conc[FL_SF]) e |= 0x80;
    if (S->fl_conc[FL_OF]) e |= 0x800;
    return e;
}



static void sx_z3_err(Z3_context c, Z3_error_code e)
{


    fprintf(stderr, "[symexec] z3 error %d: %s\n", (int)e,
            Z3_get_error_msg(c, e));
}

VmSymState *vmsx_new(VmsxReadMem rd, void *ud)
{
    return vmsx_new_ctx(rd, ud, NULL);
}



VmSymState *vmsx_new_ctx(VmsxReadMem rd, void *ud, void *external_ctx)
{
    VmSymState *S = (VmSymState *)calloc(1, sizeof(VmSymState));
    if (!S) return NULL;
    S->rd = rd;
    S->rd_ud = ud;
#ifdef HAVE_Z3
    if (external_ctx) {
        S->ctx = (Z3_context)external_ctx;
        S->ctx_owned = 0;
    } else {
        Z3_config cfg = Z3_mk_config();
        S->ctx = Z3_mk_context(cfg);
        Z3_del_config(cfg);
        S->ctx_owned = 1;
    }
    S->bv8 = Z3_mk_bv_sort(S->ctx, 8);
    S->bv64 = Z3_mk_bv_sort(S->ctx, 64);
    Z3_set_error_handler(S->ctx, sx_z3_err);
    Z3_symbol kn = Z3_mk_string_symbol(S->ctx, "K!mem");
    Z3_sort ss = Z3_mk_array_sort(S->ctx, S->bv64, S->bv8);
    S->mem_arr = Z3_mk_const(S->ctx, kn, ss);
#endif
    return S;
}

void vmsx_free(VmSymState *S)
{
    if (!S) return;
    SymPage *p = S->pages;
    while (p) { SymPage *n = p->next; free(p); p = n; }
    SymByte *b = S->shadow;
    while (b) { SymByte *n = b->next; free(b); b = n; }
#ifdef HAVE_Z3
    if (S->ctx_owned && S->ctx) Z3_del_context(S->ctx);
#endif
    free(S);
}

void vmsx_reset(VmSymState *S)
{
    for (int i = 0; i < 16; i++) {
        S->reg[i].sym = 0;
        S->reg[i].conc = 0;
#ifdef HAVE_Z3
        S->reg[i].expr = NULL;
        S->seed_expr[i] = NULL;
#endif
        S->seeds[i] = 0;
    }
    for (int f = 0; f < 6; f++) sx_fl_conc_set(S, f, 0);
    SymByte *b = S->shadow;
    while (b) { SymByte *n = b->next; free(b); b = n; }
    S->shadow = NULL;
    S->wr_count = 0;
    S->ldr_count = 0;
    S->rd_addr_sym = S->st_addr_sym = 0;
    S->have_jump = 0;
    S->jump.sym = 0;
    S->jump.conc = 0;
    S->stopped = S->diverged = 0;
    S->cb_stop = 0;
    S->stop_reason[0] = '\0';
#ifdef HAVE_Z3
    S->mem_arr = NULL;
    Z3_symbol kn = Z3_mk_string_symbol(S->ctx, "K!mem");
    Z3_sort ss = Z3_mk_array_sort(S->ctx, S->bv64, S->bv8);
    S->mem_arr = Z3_mk_const(S->ctx, kn, ss);
    S->mem_stores = 0;
#endif


}

void vmsx_set_reg64(VmSymState *S, int reg, DWORD64 v)
{
    if (reg < 0 || reg > 15) return;
    S->reg[reg].sym = 0;
    S->reg[reg].conc = v;
#ifdef HAVE_Z3
    S->reg[reg].expr = NULL;
#endif
}

DWORD64 vmsx_reg64(VmSymState *S, int reg)
{
    if (reg < 0 || reg > 15) return 0;
    return S->reg[reg].conc;
}

int vmsx_reg_sym(VmSymState *S, int reg)
{
    if (!S || reg < 0 || reg > 15) return 0;
    return S->reg[reg].sym;
}

DWORD64 vmsx_reg_sym_conc(VmSymState *S, int reg)
{
    if (reg < 0 || reg > 15) return 0;
    return S->reg[reg].sym ? S->reg[reg].conc : S->reg[reg].conc;
}

int vmsx_seed_reg(VmSymState *S, int reg, const char *name)
{
    if (reg < 0 || reg > 15) return 0;
    S->seeds[reg] = 1;
#ifdef HAVE_Z3
    Z3_symbol n = Z3_mk_string_symbol(S->ctx, name ? name : "seed");
    Z3_ast c = Z3_mk_const(S->ctx, n, S->bv64);
    S->seed_expr[reg] = c;
    S->reg[reg].sym = 1;
    S->reg[reg].expr = c;
#else
    (void)name;


#endif
    return 1;
}

int vmsx_reg_symbolic(VmSymState *S, int reg)
{
    if (reg < 0 || reg > 15) return 0;
    return S->reg[reg].sym ? 1 : (S->seeds[reg] ? 1 : 0);
}

int vmsx_z3_active(void)
{
#ifdef HAVE_Z3
    return 1;
#else
    return 0;
#endif
}

const char *vmsx_stop_reason(VmSymState *S) { return S->stop_reason; }



static SymByte *sx_shadow_find(VmSymState *S, DWORD64 addr)
{
    for (SymByte *b = S->shadow; b; b = b->next)
        if (b->addr == addr) return b;
    return NULL;
}

static void sx_shadow_set(VmSymState *S, DWORD64 addr, BYTE val
#ifdef HAVE_Z3
                          , Z3_ast expr
#endif
                          )
{
    SymByte *b = sx_shadow_find(S, addr);
    if (!b) {
        b = (SymByte *)calloc(1, sizeof(SymByte));
        if (!b) return;
        b->addr = addr;
        b->next = S->shadow;
        S->shadow = b;
    }
    b->val = val;
#ifdef HAVE_Z3
    b->expr = expr;
#endif
}



typedef struct {
    int size;
    int is_mem;
    int reg;
    int hi8;
    int base, index, scale;
    int riprel;
    int64_t disp;
    DWORD64 imm;
} OpView;

static void op_view(VdecInsn *di, int i, OpView *v)
{
    memset(v, 0, sizeof(*v));
    v->reg = -1;
    v->base = -1;
    v->index = -1;
    VdecOperand *o = &di->ops[i];
    v->size = o->size ? o->size : 4;
    if (o->type == VDEC_T_REG) {
        v->is_mem = 0;
        v->reg = o->reg == 0xFF ? -1 : o->reg;
        v->hi8 = o->riprel ? 1 : 0;
    } else if (o->type == VDEC_T_MEM) {
        v->is_mem = 1;
        v->base = o->base == 0xFF ? -1 : o->base;
        v->index = o->index == 0xFF ? -1 : o->index;
        v->scale = o->scale ? o->scale : 1;
        v->riprel = o->riprel;
        int64_t d = (int64_t)(int32_t)o->disp;
        v->disp = d;
    } else {
        v->imm = o->imm;
    }
}

static DWORD64 sx_mask(int size)
{
    switch (size) {
    case 1: return 0xFF;
    case 2: return 0xFFFF;
    case 4: return 0xFFFFFFFFULL;
    default: return 0xFFFFFFFFFFFFFFFFULL;
    }
}


static SymVal sx_read_op(VmSymState *S, VdecInsn *di, int i, DWORD64 insn_addr, int insn_len)
{
    OpView v;
    op_view(di, i, &v);
    SymVal r = {0, 0
#ifdef HAVE_Z3
                , NULL
#endif
               };
    if (!di->ops[i].type) return r;
    if (v.is_mem) {
        SymVal addr;
        addr.sym = 0;
        addr.conc = v.disp;
#ifdef HAVE_Z3
        addr.expr = NULL;
        if (v.riprel) {
            addr.conc = insn_addr + (DWORD64)insn_len + (DWORD64)v.disp;
        } else {
            Z3_ast sum = sx_mk_num64(S, (DWORD64)v.disp);
            int any = 0;
            if (v.base >= 0) {
                sum = Z3_mk_bvadd(S->ctx, sum, sx_val_expr(S, &S->reg[v.base]));
                any = 1;
            }
            if (v.index >= 0) {
                Z3_ast ix = sx_val_expr(S, &S->reg[v.index]);
                Z3_ast scaled = Z3_mk_bvmul(S->ctx,
                                              Z3_mk_unsigned_int64(S->ctx, (DWORD64)v.scale, S->bv64),
                                              ix);
                sum = Z3_mk_bvadd(S->ctx, sum, scaled);
                any = 1;
            }
            if (any && (S->reg[v.base].sym || (v.index >= 0 && S->reg[v.index].sym)))
                addr.sym = 1, addr.expr = sum;
        }


        {
            DWORD64 a = (DWORD64)v.disp;
            if (v.base >= 0) a += S->reg[v.base].conc;
            if (v.index >= 0) a += (DWORD64)v.scale * S->reg[v.index].conc;
            addr.conc = a;
        }
#else
        if (v.riprel) {
            addr.conc = insn_addr + (DWORD64)insn_len + (DWORD64)v.disp;
        } else {
            DWORD64 a = (DWORD64)v.disp;
            if (v.base >= 0) a += S->reg[v.base].conc;
            if (v.index >= 0) a += (DWORD64)v.scale * S->reg[v.index].conc;
            addr.conc = a;
        }
#endif

        if (!addr.sym) {
            BYTE buf[8];
            if (!sx_mem_read(S, addr.conc, buf, v.size)) {
                snprintf(S->stop_reason, sizeof(S->stop_reason),
                         "mem read %llx failed", (unsigned long long)addr.conc);
                S->stopped = 1;
                return r;
            }
            DWORD64 x = 0;
            for (int b = 0; b < v.size; b++) x |= (DWORD64)buf[b] << (8 * b);
            r.conc = x;
            if (S->ldr_count < 512) {
                S->ldr[S->ldr_count].addr = addr.conc;
                S->ldr[S->ldr_count].val = x;
                S->ldr[S->ldr_count].size = v.size;
                S->ldr[S->ldr_count].addr_sym = 0;
                S->ldr_count++;
            }

#ifdef HAVE_Z3
            SymByte *sb[8];
            int any_sym = 0;
            for (int b = 0; b < v.size; b++) {
                sb[b] = sx_shadow_find(S, addr.conc + (DWORD64)b);
                if (sb[b] && sb[b]->expr) any_sym = 1;
            }
            if (getenv("VMC_DEBUG3") && ((addr.conc >= 0x140010000 &&
                addr.conc < 0x140010100) ||
                (addr.conc >= 0x140011000 && addr.conc < 0x140011010)))
                printf("[vmc-load] @%llx size=%d any_sym=%d val=%llx\n",
                       (unsigned long long)addr.conc, v.size, any_sym,
                       (unsigned long long)r.conc);
            if (any_sym) {
                Z3_ast acc = NULL;
                for (int b = v.size - 1; b >= 0; b--) {
                    /* sb[]->expr is an 8-bit byte; concrete bytes must be
                       8-bit too — a 64-bit numeral here used to mix widths
                       in the concat and produce corrupt ASTs */
                    Z3_ast be = sb[b] && sb[b]->expr
                                   ? sb[b]->expr
                                   : sx_mk_num8(S, sb[b] ? sb[b]->val : buf[b]);
                    if (!be) { any_sym = 0; break; }
                    acc = acc ? Z3_mk_concat(S->ctx, acc, be) : be;
                }
                if (any_sym && acc) {
                    r.sym = 1;
                    r.expr = v.size == 8 ? acc
                                        : Z3_mk_zero_ext(S->ctx, 64 - 8 * v.size, acc);

                    if (sb[0]) r.conc = sb[0]->val;
                }
            }
#endif
            return r;
        }




        S->rd_addr_sym = 1;
        if (getenv("VMC_DEBUG3"))
            printf("[vmc-loadsym] @%llx size=%d base=%d basesym=%d "
                   "index=%d idxsym=%d\n",
                   (unsigned long long)addr.conc, v.size,
                   v.base, (v.base >= 0) ? S->reg[v.base].sym : -1,
                   v.index, (v.index >= 0) ? S->reg[v.index].sym : -1);
        {
            BYTE cbuf[8] = {0};
            if (sx_mem_read(S, addr.conc, cbuf, v.size)) {
                DWORD64 x = 0;
                for (int b = 0; b < v.size; b++)
                    x |= (DWORD64)cbuf[b] << (8 * b);
                r.conc = x;
            }
            if (S->ldr_count < 512) {
                S->ldr[S->ldr_count].addr = addr.conc;
                S->ldr[S->ldr_count].val = r.conc;
                S->ldr[S->ldr_count].size = v.size;
                S->ldr[S->ldr_count].addr_sym = 1;
                S->ldr_count++;
            }
        }
#ifdef HAVE_Z3
        Z3_ast bytes[8];
        for (int b = 0; b < v.size; b++) {
            Z3_ast ad = Z3_mk_bvadd(S->ctx, addr.expr,
                                     sx_mk_num64(S, (DWORD64)b));
            bytes[b] = Z3_mk_select(S->ctx, S->mem_arr, ad);
        }
        Z3_ast acc = NULL;
        for (int b = v.size - 1; b >= 0; b--)
            acc = acc ? Z3_mk_concat(S->ctx, acc, bytes[b]) : bytes[b];
        r.sym = 1;
        r.expr = v.size == 8 ? acc
                             : Z3_mk_zero_ext(S->ctx, 64 - 8 * v.size, acc);
#else
        snprintf(S->stop_reason, sizeof(S->stop_reason),
                 "symbolic memory address without z3");
        S->stopped = 1;
#endif
        return r;
    }
    if (v.reg < 0) {

        r.conc = v.imm & sx_mask(v.size);
        return r;
    }

    if (v.size == 8) {
        r = S->reg[v.reg];
        return r;
    }
    r = S->reg[v.reg];
    r.conc = (S->reg[v.reg].conc >> (v.hi8 ? 8 : 0)) & sx_mask(v.size);
#ifdef HAVE_Z3
    if (S->reg[v.reg].sym) {
        Z3_ast e = S->reg[v.reg].expr;
        r.expr = sx_extract(S, e, 8 * v.size - 1 + (v.hi8 ? 8 : 0), v.hi8 ? 8 : 0);
        r.sym = 1;
    } else {
        r.sym = 0;
        r.expr = NULL;
    }
#endif
    return r;
}


static void sx_write_op(VmSymState *S, VdecInsn *di, int i, SymVal val,
                        DWORD64 insn_addr, int insn_len)
{
    OpView v;
    op_view(di, i, &v);
    int size = v.size;

    if (v.is_mem) {

        SymVal addr;
        addr.sym = 0;
#ifdef HAVE_Z3
        addr.expr = NULL;
#endif
#ifdef HAVE_Z3
        if (v.riprel) {
            addr.conc = insn_addr + (DWORD64)insn_len + (DWORD64)v.disp;
        } else {
            DWORD64 a = (DWORD64)v.disp;
            if (v.base >= 0) a += S->reg[v.base].conc;
            if (v.index >= 0) a += (DWORD64)v.scale * S->reg[v.index].conc;
            addr.conc = a;
            if ((v.base >= 0 && S->reg[v.base].sym) ||
                (v.index >= 0 && S->reg[v.index].sym)) {
                Z3_ast sum = sx_mk_num64(S, (DWORD64)v.disp);
                if (v.base >= 0)
                    sum = Z3_mk_bvadd(S->ctx, sum, sx_val_expr(S, &S->reg[v.base]));
                if (v.index >= 0)
                    sum = Z3_mk_bvadd(S->ctx, sum,
                        Z3_mk_bvmul(S->ctx,
                                     Z3_mk_unsigned_int64(S->ctx, (DWORD64)v.scale, S->bv64),
                                     sx_val_expr(S, &S->reg[v.index])));
                addr.sym = 1;
                addr.expr = sum;
            }
        }
#else
        if (v.riprel) {
            addr.conc = insn_addr + (DWORD64)insn_len + (DWORD64)v.disp;
        } else {
            DWORD64 a = (DWORD64)v.disp;
            if (v.base >= 0) a += S->reg[v.base].conc;
            if (v.index >= 0) a += (DWORD64)v.scale * S->reg[v.index].conc;
            addr.conc = a;
        }
#endif


        if (S->wr_count < 512) {
            S->wr[S->wr_count].addr = addr.conc;
            S->wr[S->wr_count].val = val.conc & sx_mask(size);
            S->wr[S->wr_count].size = size;
            S->wr[S->wr_count].addr_sym = addr.sym;
            S->wr[S->wr_count].val_sym = val.sym;
#ifdef HAVE_Z3
            int am = 0, vm2 = 0;
            for (int g = 0; g < 16; g++) {
                if (!S->seed_expr[g]) continue;
                if (addr.sym && sx_depends(S->ctx, addr.expr, S->seed_expr[g]))
                    am |= 1 << g;
                if (val.sym && sx_depends(S->ctx, val.expr, S->seed_expr[g]))
                    vm2 |= 1 << g;
            }
            S->wr[S->wr_count].addr_deps = am;
            S->wr[S->wr_count].val_deps = vm2;
#else
            S->wr[S->wr_count].addr_deps = 0;
            S->wr[S->wr_count].val_deps = 0;
#endif
            S->wr_count++;
        }
        if (addr.sym) {
            S->st_addr_sym = 1;
#ifdef HAVE_Z3
            for (int b = 0; b < size; b++) {
                Z3_ast ad = Z3_mk_bvadd(S->ctx, addr.expr,
                                         sx_mk_num64(S, (DWORD64)b));
                Z3_ast by = sx_extract(S, sx_val_expr(S, &val), 8 * b + 7, 8 * b);
                S->mem_arr = Z3_mk_store(S->ctx, S->mem_arr, ad, by);
                S->mem_stores++;
            }
#endif
            return;
        }

        BYTE buf[8];
        for (int b = 0; b < size; b++) buf[b] = (BYTE)((val.conc >> (8 * b)) & 0xFF);
        sx_mem_write_raw(S, addr.conc, buf, size);
#ifdef HAVE_Z3
        for (int b = 0; b < size; b++) {
            Z3_ast by;
            if (val.sym) {
                by = sx_extract(S, val.expr, 8 * b + 7, 8 * b);
                sx_shadow_set(S, addr.conc + (DWORD64)b, buf[b], by);


                S->mem_arr = Z3_mk_store(S->ctx, S->mem_arr,
                                         sx_mk_num64(S, addr.conc + (DWORD64)b),
                                         by);
                S->mem_stores++;
            } else {




                sx_shadow_set(S, addr.conc + (DWORD64)b, buf[b], NULL);
            }
        }
#else
        for (int b = 0; b < size; b++)
            sx_shadow_set(S, addr.conc + (DWORD64)b, buf[b]);
#endif
        return;
    }

    if (v.reg < 0) return;
    int reg = v.reg;
    if (size == 8) {
        S->reg[reg] = val;
        return;
    }
    if (size == 4) {

#ifdef HAVE_Z3
        if (val.sym) {
            S->reg[reg].conc = val.conc & 0xFFFFFFFFULL;
            sx_set_expr(S, &S->reg[reg], sx_zext64(S, val.expr, 4));
            return;
        }
#endif
        sx_set_conc(S, &S->reg[reg], val.conc & 0xFFFFFFFFULL);
        return;
    }

    DWORD64 old = S->reg[reg].conc;
    int shift = v.hi8 ? 8 : 0;
    DWORD64 maskv = sx_mask(size) << shift;
    DWORD64 newv = (old & ~maskv) | ((val.conc & sx_mask(size)) << shift);
#ifdef HAVE_Z3
    if (S->reg[reg].sym || val.sym) {
        S->reg[reg].conc = newv;
        Z3_ast old_e = sx_val_expr(S, &S->reg[reg]);
        Z3_ast low = val.sym ? sx_val_expr(S, &val)
                             : sx_mk_num64(S, val.conc & sx_mask(size));
        if (val.sym) low = sx_trunc(S, low, size);
        Z3_ast merged;
        if (v.hi8) {
            merged = Z3_mk_concat(S->ctx,
                                  sx_trunc(S, low, 1),
                                  Z3_mk_concat(S->ctx,
                                               sx_extract(S, old_e, 55, 8),
                                               sx_extract(S, old_e, 7, 0)));
        } else if (size == 2) {
            merged = Z3_mk_concat(S->ctx, sx_extract(S, old_e, 63, 16),
                                  sx_trunc(S, low, 2));
        } else {
            merged = Z3_mk_concat(S->ctx, sx_extract(S, old_e, 63, 8),
                                  sx_trunc(S, low, 1));
        }
        sx_set_expr(S, &S->reg[reg], merged);
        return;
    }
#endif
    sx_set_conc(S, &S->reg[reg], newv);
}



typedef struct {
    SymVal res;
    int flags_set;
    int cf_sym, zf_sym, sf_sym, of_sym, af_sym, pf_sym;
    BYTE cf, zf, sf, of, af, pf;
} AluOut;

static void alu_flags_add(VmSymState *S, DWORD64 a, DWORD64 b, int size,
                          DWORD64 carry_in, int keep_cf, AluOut *o)
{
    (void)S;
    DWORD64 mask = sx_mask(size);
    a &= mask; b &= mask;
    int bits = size * 8;
    DWORD64 sum = a + b + carry_in;
    o->res.conc = sum & mask;
    o->res.sym = 0;
    o->cf = (sum > mask) ? 1 : 0;
    o->zf = (o->res.conc == 0);
    o->sf = (int)((o->res.conc >> (bits - 1)) & 1);
    DWORD64 sa = (a >> (bits - 1)) & 1, sb = (b >> (bits - 1)) & 1,
            sr = (DWORD64)o->sf;
    o->of = (sa == sb && sr != sa) ? 1 : 0;
    o->af = (int)(((a ^ b ^ o->res.conc) >> 4) & 1);
    o->pf = sx_parity((BYTE)o->res.conc);
    o->flags_set = 1;
    if (keep_cf) o->cf = (o->cf || 0);
}

static void alu_sub(VmSymState *S, DWORD64 a, DWORD64 b, int size,
                   DWORD64 borrow, int keep_cf, AluOut *o)
{
    alu_flags_add(S, a, (~b) & sx_mask(size), size, 1 - borrow, keep_cf, o);


    o->cf = !o->cf;

    int bits = size * 8;
    (void)S;
    DWORD64 sa = (a >> (bits - 1)) & 1, sb = (b >> (bits - 1)) & 1,
            sr = (o->res.conc >> (bits - 1)) & 1;
    o->of = (sa != sb && sr == sb) ? 1 : 0;
    o->af = (int)(((a ^ b ^ o->res.conc) >> 4) & 1);
    (void)S;
}

static void alu_logic(VmSymState *S, DWORD64 a, DWORD64 b, int size, int is_and,
                     int is_or, AluOut *o)
{
    (void)S;
    DWORD64 mask = sx_mask(size);
    DWORD64 r = is_and ? (a & b) : is_or ? (a | b) : (a ^ b);
    o->res.conc = r & mask;
    o->res.sym = 0;
    o->cf = o->of = o->af = 0;
    int bits = size * 8;
    o->zf = (o->res.conc == 0);
    o->sf = (int)((o->res.conc >> (bits - 1)) & 1);
    o->pf = sx_parity((BYTE)o->res.conc);
    o->flags_set = 1;
}


static void fl_commit(VmSymState *S, AluOut *o, int keep_cf)
{
    if (!o->flags_set) return;
    sx_fl_conc_set(S, FL_ZF, o->zf);
    sx_fl_conc_set(S, FL_SF, o->sf);
    sx_fl_conc_set(S, FL_PF, o->pf);
    sx_fl_conc_set(S, FL_AF, o->af);
    sx_fl_conc_set(S, FL_OF, o->of);
    if (!keep_cf) sx_fl_conc_set(S, FL_CF, o->cf);
}

#ifdef HAVE_Z3
static Z3_ast alu_expr(VmSymState *S, SymVal *a, SymVal *b, int size, int op)
{
    Z3_ast ea = sx_trunc(S, sx_val_expr(S, a), size);
    Z3_ast eb = sx_trunc(S, sx_val_expr(S, b), size);
    Z3_ast r;
    switch (op) {
    case VDEC_INS_ADD: r = Z3_mk_bvadd(S->ctx, ea, eb); break;
    case VDEC_INS_SUB: r = Z3_mk_bvsub(S->ctx, ea, eb); break;
    case VDEC_INS_AND: r = Z3_mk_bvand(S->ctx, ea, eb); break;
    case VDEC_INS_OR:  r = Z3_mk_bvor(S->ctx, ea, eb); break;
    case VDEC_INS_XOR: r = Z3_mk_bvxor(S->ctx, ea, eb); break;
    default: r = ea; break;
    }
    return r;
}
#endif

#ifdef HAVE_Z3
static Z3_ast sx_cond_expr(VmSymState *S, int cc)
{
    Z3_context c = S->ctx;
    Z3_ast cf = S->fl_expr[FL_CF], zf = S->fl_expr[FL_ZF],
          sf = S->fl_expr[FL_SF], of = S->fl_expr[FL_OF],
          pf = S->fl_expr[FL_PF];
    Z3_ast t = Z3_mk_true(c);
    Z3_ast f = Z3_mk_false(c);
#define B(x) ((x) ? (x) : t)
#define NT(x) ((x) ? Z3_mk_not(c, x) : t)
    Z3_ast pair[2];
    switch (cc) {
    case 0: return B(of);
    case 1: return NT(of);
    case 2: return B(cf);
    case 3: return NT(cf);
    case 4: return B(zf);
    case 5: return NT(zf);
    case 6: pair[0] = B(cf); pair[1] = B(zf); return Z3_mk_or(c, 2, pair);
    case 7: pair[0] = NT(cf); pair[1] = NT(zf); return Z3_mk_and(c, 2, pair);
    case 8: return B(sf);
    case 9: return NT(sf);
    case 10: return B(pf);
    case 11: return NT(pf);
    case 12: pair[0] = B(sf); pair[1] = B(of); return Z3_mk_xor(c, pair[0], pair[1]);
    case 13: pair[0] = B(sf); pair[1] = B(of);
             return Z3_mk_not(c, Z3_mk_xor(c, pair[0], pair[1]));
    case 14: pair[0] = B(zf); pair[1] = Z3_mk_xor(c, B(sf), B(of));
             return Z3_mk_or(c, 2, pair);
    case 15: pair[0] = NT(zf); pair[1] = Z3_mk_not(c, Z3_mk_xor(c, B(sf), B(of)));
             return Z3_mk_and(c, 2, pair);
    default: return t;
    }
#undef B
#undef NT
}
#endif

static int cond_eval(VmSymState *S, int cc, int *concrete)
{
    *concrete = 1;
#ifdef HAVE_Z3
    if (S->fl_sym[FL_CF] || S->fl_sym[FL_ZF] || S->fl_sym[FL_SF] ||
        S->fl_sym[FL_OF] || S->fl_sym[FL_PF]) {
        *concrete = 0;
        return 0;
    }
#endif
    int cf = S->fl_conc[FL_CF], zf = S->fl_conc[FL_ZF],
        sf = S->fl_conc[FL_SF], of = S->fl_conc[FL_OF], pf = S->fl_conc[FL_PF];
    switch (cc) {
    case 0: return of;
    case 1: return !of;
    case 2: return cf;
    case 3: return !cf;
    case 4: return zf;
    case 5: return !zf;
    case 6: return cf || zf;
    case 7: return !cf && !zf;
    case 8: return sf;
    case 9: return !sf;
    case 10: return pf;
    case 11: return !pf;
    case 12: return sf != of;
    case 13: return sf == of;
    case 14: return zf || (sf != of);
    case 15: return !zf && sf == of;
    default: return 0;
    }
}



int vmsx_exec(VmSymState *S, const BYTE *bytes, int len, DWORD64 addr,
              int jcc_taken)
{
    if (S->stopped) return 0;
    VdecInsn di;
    memset(&di, 0, sizeof(di));
    if (!vdec_decode_ex(bytes, len, &di, 0)) {
        snprintf(S->stop_reason, sizeof(S->stop_reason),
                 "decode failed @%llx", (unsigned long long)addr);
        S->stopped = 1;
        return 0;
    }

    switch (di.insn) {
    case VDEC_INS_NOP_:
        return 1;

    case VDEC_INS_MOV: {
        SymVal a = sx_read_op(S, &di, 1, addr, di.len);
        if (S->stopped) return 0;
        sx_write_op(S, &di, 0, a, addr, di.len);
        return 1;
    }
    case VDEC_INS_MOVZX: {
        SymVal a = sx_read_op(S, &di, 1, addr, di.len);
        if (S->stopped) return 0;
        OpView dv, sv;
        op_view(&di, 0, &dv);
        op_view(&di, 1, &sv);
        SymVal r = a;
#ifdef HAVE_Z3
        if (r.sym) sx_set_expr(S, &r, sx_zext64(S, r.expr, sv.size));
        else
#endif
        r.conc &= sx_mask(sv.size);
        sx_write_op(S, &di, 0, r, addr, di.len);
        return 1;
    }
    case VDEC_INS_MOVSX:
    case VDEC_INS_MOVSXD: {
        SymVal a = sx_read_op(S, &di, 1, addr, di.len);
        if (S->stopped) return 0;
        OpView sv;
        op_view(&di, 1, &sv);
        int bits = sv.size * 8;
        DWORD64 sign = (a.conc >> (bits - 1)) & 1;
        DWORD64 ext = sign ? ~sx_mask(sv.size) : 0;
        SymVal r = a;
#ifdef HAVE_Z3
        if (r.sym) sx_set_expr(S, &r, sx_sext64(S, r.expr, sv.size));
        else
#endif
        r.conc = (a.conc & sx_mask(sv.size)) | ext;
        sx_write_op(S, &di, 0, r, addr, di.len);
        return 1;
    }
    case VDEC_INS_LEA: {
        OpView sv;
        op_view(&di, 1, &sv);
        SymVal r = {0, 0
#ifdef HAVE_Z3
                    , NULL
#endif
                   };

        if (!sv.is_mem) return 1;
        DWORD64 a = (DWORD64)(unsigned int)sv.disp;
        if (sv.base >= 0) a += S->reg[sv.base].conc;
        if (sv.index >= 0) a += (DWORD64)sv.scale * S->reg[sv.index].conc;
        if (sv.riprel) a = addr + (DWORD64)di.len + (DWORD64)(unsigned int)sv.disp;
        r.conc = a;
#ifdef HAVE_Z3
        if ((sv.base >= 0 && S->reg[sv.base].sym) ||
            (sv.index >= 0 && S->reg[sv.index].sym)) {
            Z3_ast sum = sx_mk_num64(S, (DWORD64)(unsigned int)sv.disp);
            if (sv.base >= 0)
                sum = Z3_mk_bvadd(S->ctx, sum, sx_val_expr(S, &S->reg[sv.base]));
            if (sv.index >= 0)
                sum = Z3_mk_bvadd(S->ctx, sum,
                    Z3_mk_bvmul(S->ctx,
                                 Z3_mk_unsigned_int64(S->ctx, (DWORD64)sv.scale, S->bv64),
                                 sx_val_expr(S, &S->reg[sv.index])));
            sx_set_expr(S, &r, sum);
        }
#endif
        sx_write_op(S, &di, 0, r, addr, di.len);
        return 1;
    }
    case VDEC_INS_XCHG: {
        SymVal a = sx_read_op(S, &di, 0, addr, di.len);
        SymVal b = sx_read_op(S, &di, 1, addr, di.len);
        if (S->stopped) return 0;
        sx_write_op(S, &di, 0, b, addr, di.len);
        sx_write_op(S, &di, 1, a, addr, di.len);
        return 1;
    }

    case VDEC_INS_ADD:
    case VDEC_INS_ADC:
    case VDEC_INS_SUB:
    case VDEC_INS_SBB:
    case VDEC_INS_AND:
    case VDEC_INS_OR:
    case VDEC_INS_CMP:
    case VDEC_INS_TEST:
    case VDEC_INS_XOR: {
        SymVal a = sx_read_op(S, &di, 0, addr, di.len);
        SymVal b = sx_read_op(S, &di, 1, addr, di.len);
        if (S->stopped) return 0;
        OpView dv;
        op_view(&di, 0, &dv);
        int size = dv.size ? dv.size : 4;
        int cmp = (di.insn == VDEC_INS_CMP || di.insn == VDEC_INS_TEST);
        int is_logic = (di.insn == VDEC_INS_AND || di.insn == VDEC_INS_OR ||
                        di.insn == VDEC_INS_XOR || di.insn == VDEC_INS_TEST);
        SymVal res = {0, 0
#ifdef HAVE_Z3
                      , NULL
#endif
                     };

        if (is_logic) {
            AluOut o;
            int op = (di.insn == VDEC_INS_AND || di.insn == VDEC_INS_TEST)
                         ? VDEC_INS_AND
                         : (di.insn == VDEC_INS_OR ? VDEC_INS_OR : VDEC_INS_XOR);
            alu_logic(S, a.conc, b.conc, size,
                      op == VDEC_INS_AND, op == VDEC_INS_OR, &o);
            res.conc = o.res.conc;
            res.sym = 0;
#ifdef HAVE_Z3
            if (a.sym || b.sym) {
                Z3_ast e = alu_expr(S, &a, &b, size, op);
                Z3_ast s = Z3_simplify(S->ctx, e);
                res.sym = 1;
                res.expr = sx_zext64(S, s, size);
                Z3_ast zero = Z3_mk_int64(S->ctx, 0, S->bv8);
                sx_fl_expr_set(S, FL_CF, zero);
                sx_fl_expr_set(S, FL_OF, zero);
                sx_fl_expr_set(S, FL_ZF,
                    Z3_mk_eq(S->ctx, e, Z3_mk_int64(S->ctx, 0, Z3_get_sort(S->ctx, e))));

                sx_fl_expr_set(S, FL_SF, NULL);
                S->fl_sym[FL_SF] = 0;
                S->fl_sym[FL_PF] = 0;
                S->fl_conc[FL_PF] = 0;
                S->fl_conc[FL_AF] = 0;
            } else
#endif
            {
                fl_commit(S, &o, 0);
            }
        } else {

            {
                AluOut o;
                if (di.insn == VDEC_INS_ADD)
                    alu_flags_add(S, a.conc, b.conc, size, 0, 0, &o);
                else if (di.insn == VDEC_INS_ADC)
                    alu_flags_add(S, a.conc, b.conc, size,
                                  S->fl_conc[FL_CF], 0, &o);
                else if (di.insn == VDEC_INS_SUB)
                    alu_sub(S, a.conc, b.conc, size, 0, 0, &o);
                else
                    alu_sub(S, a.conc, b.conc, size, S->fl_conc[FL_CF], 0, &o);
                res.conc = o.res.conc;
                res.sym = 0;
            }
#ifdef HAVE_Z3
            if (a.sym || b.sym) {
                Z3_ast e = alu_expr(S, &a, &b, size,
                                    (di.insn == VDEC_INS_ADD || di.insn == VDEC_INS_ADC)
                                        ? VDEC_INS_ADD
                                        : VDEC_INS_SUB);
                res.sym = 1;
                res.expr = sx_zext64(S, e, size);


                S->fl_sym[FL_CF] = 0;
                S->fl_sym[FL_OF] = 0;
                S->fl_sym[FL_ZF] = 0;
                S->fl_sym[FL_SF] = 0;
                S->fl_sym[FL_AF] = 0;



                Z3_ast zero = Z3_mk_int64(S->ctx, 0, S->bv8);
                Z3_ast e8 = sx_trunc(S, e, 1);
                sx_fl_expr_set(S, FL_ZF,
                    Z3_mk_eq(S->ctx, sx_zext64(S, e8, 1),
                             Z3_mk_unsigned_int64(S->ctx, 0, S->bv64)));
                Z3_sort b1 = Z3_mk_bv_sort(S->ctx, 1);
                sx_fl_expr_set(S, FL_SF,
                    Z3_mk_eq(S->ctx, sx_extract(S, e, size * 8 - 1, size * 8 - 1),
                             Z3_mk_int64(S->ctx, 1, b1)));
                sx_fl_conc_set(S, FL_CF, 0);
                sx_fl_conc_set(S, FL_OF, 0);
                sx_fl_conc_set(S, FL_AF, 0);
            } else
#endif
            {
                AluOut o;
                if (di.insn == VDEC_INS_ADD)
                    alu_flags_add(S, a.conc, b.conc, size, 0, 0, &o);
                else if (di.insn == VDEC_INS_ADC)
                    alu_flags_add(S, a.conc, b.conc, size,
                                  S->fl_conc[FL_CF], 0, &o);
                else if (di.insn == VDEC_INS_SUB)
                    alu_sub(S, a.conc, b.conc, size, 0, 0, &o);
                else
                    alu_sub(S, a.conc, b.conc, size, S->fl_conc[FL_CF], 0, &o);
                res.conc = o.res.conc;
                fl_commit(S, &o, 0);
            }
        }
        if (!cmp) sx_write_op(S, &di, 0, res, addr, di.len);
        return 1;
    }

    case VDEC_INS_INC:
    case VDEC_INS_DEC: {
        OpView dv;
        op_view(&di, 0, &dv);
        int size = dv.size ? dv.size : 4;
        SymVal a = sx_read_op(S, &di, 0, addr, di.len);
        if (S->stopped) return 0;
        SymVal res;
        if (a.sym) {
            AluOut o2;
            if (di.insn == VDEC_INS_INC)
                alu_flags_add(S, a.conc, 1, size, 0, 1, &o2);
            else
                alu_sub(S, a.conc, 1, size, 0, 1, &o2);
            res = o2.res;
#ifdef HAVE_Z3
            Z3_ast e = di.insn == VDEC_INS_INC
                ? Z3_mk_bvadd(S->ctx, sx_trunc(S, a.expr, size),
                               Z3_mk_int64(S->ctx, 1, Z3_get_sort(S->ctx, sx_trunc(S, a.expr, size))))
                : Z3_mk_bvsub(S->ctx, sx_trunc(S, a.expr, size),
                               Z3_mk_int64(S->ctx, 1, Z3_get_sort(S->ctx, sx_trunc(S, a.expr, size))));
            sx_set_expr(S, &res, sx_zext64(S, e, size));
#endif
            S->fl_sym[FL_CF] = 0;
        } else {
            AluOut o;
            if (di.insn == VDEC_INS_INC)
                alu_flags_add(S, a.conc, 1, size, 0, 1, &o);
            else
                alu_sub(S, a.conc, 1, size, 0, 1, &o);
            res = o.res;

            int cf = S->fl_conc[FL_CF];
            fl_commit(S, &o, 1);
            sx_fl_conc_set(S, FL_CF, cf);
        }
        sx_write_op(S, &di, 0, res, addr, di.len);
        return 1;
    }

    case VDEC_INS_NOT: {
        SymVal a = sx_read_op(S, &di, 0, addr, di.len);
        OpView dv;
        op_view(&di, 0, &dv);
        SymVal r;
        r.sym = a.sym;
        r.conc = (~a.conc) & sx_mask(dv.size);
#ifdef HAVE_Z3
        r.expr = a.expr;
        if (a.sym) sx_set_expr(S, &r, sx_zext64(S,
            Z3_mk_bvnot(S->ctx, sx_trunc(S, a.expr, dv.size)), dv.size));
#endif
        sx_write_op(S, &di, 0, r, addr, di.len);
        return 1;
    }
    case VDEC_INS_NEG: {
        SymVal a = sx_read_op(S, &di, 0, addr, di.len);
        OpView dv;
        op_view(&di, 0, &dv);
        AluOut o;
        alu_sub(S, 0, a.conc, dv.size, 0, 0, &o);
        o.cf = (a.conc & sx_mask(dv.size)) != 0;
        SymVal r = o.res;
        fl_commit(S, &o, 0);
        sx_fl_conc_set(S, FL_CF, o.cf);
        sx_write_op(S, &di, 0, r, addr, di.len);
        return 1;
    }

    case VDEC_INS_SHL:
    case VDEC_INS_SHR:
    case VDEC_INS_SAR:
    case VDEC_INS_ROL:
    case VDEC_INS_ROR: {
        SymVal a = sx_read_op(S, &di, 0, addr, di.len);
        SymVal c = sx_read_op(S, &di, 1, addr, di.len);
        if (S->stopped) return 0;
        OpView dv;
        op_view(&di, 0, &dv);
        int size = dv.size ? dv.size : 4;
        int bits = size * 8;
        if (a.sym || c.sym) {
            snprintf(S->stop_reason, sizeof(S->stop_reason),
                     "symbolic shift not modeled");
            S->stopped = 1;
            return 0;
        }
        int cnt = (int)(c.conc & (size == 8 ? 0x3F : 0x1F));
        if (cnt == 0) return 1;
        int rot = (di.insn == VDEC_INS_ROL || di.insn == VDEC_INS_ROR);
        int cntm = rot ? cnt % bits : cnt;
        DWORD64 val = a.conc & sx_mask(size);
        DWORD64 res;
        if (rot) {
            if (di.insn == VDEC_INS_ROL)
                res = (val << cntm) | (val >> (bits - cntm));
            else
                res = (val >> cntm) | (val << (bits - cntm));
            res &= sx_mask(size);
        } else if (di.insn == VDEC_INS_SHL) {
            if (cnt >= bits) res = 0;
            else res = (val << cnt) & sx_mask(size);
        } else if (di.insn == VDEC_INS_SHR) {
            if (cnt >= bits) res = 0;
            else res = val >> cnt;
        } else {
            int64_t s = (int64_t)(val << (64 - bits)) >> (64 - bits);
            if (cnt >= bits) res = (s < 0) ? sx_mask(size) : 0;
            else res = (DWORD64)(s >> cnt) & sx_mask(size);
        }
        SymVal r = {0, res
#ifdef HAVE_Z3
                    , NULL
#endif
                   };

        if (rot) {
            sx_fl_conc_set(S, FL_CF, (int)(res & 1));
            if (cnt == 1)
                sx_fl_conc_set(S, FL_OF,
                    (int)(((res >> (bits - 1)) ^ res) & 1));
        } else {
            int cf;
            if (cnt > bits) cf = 0;
            else cf = (int)((val >> (cnt - 1)) & 1);
            sx_fl_conc_set(S, FL_CF, cf);
            sx_fl_conc_set(S, FL_ZF, res == 0);
            sx_fl_conc_set(S, FL_SF, (int)((res >> (bits - 1)) & 1));
            sx_fl_conc_set(S, FL_PF, sx_parity((BYTE)res));
            if (cnt == 1) {
                if (di.insn == VDEC_INS_SHL)
                    sx_fl_conc_set(S, FL_OF,
                        (int)(((res >> (bits - 1)) & 1) ^ (DWORD64)cf) & 1);
                else if (di.insn == VDEC_INS_SHR)
                    sx_fl_conc_set(S, FL_OF, (int)((val >> (bits - 1)) & 1));
                else
                    sx_fl_conc_set(S, FL_OF, 0);
            }
            sx_fl_conc_set(S, FL_AF, 0);
        }
        sx_write_op(S, &di, 0, r, addr, di.len);
        return 1;
    }

    case VDEC_INS_BT: {
        SymVal a = sx_read_op(S, &di, 0, addr, di.len);
        SymVal b = sx_read_op(S, &di, 1, addr, di.len);
        OpView dv;
        op_view(&di, 0, &dv);
        int bits = dv.size * 8;
        int bit = (int)(b.conc % (DWORD64)bits);
        sx_fl_conc_set(S, FL_CF, (int)((a.conc >> bit) & 1));
        return 1;
    }

    case VDEC_INS_SETCC: {
        SymVal r = {0, 0
#ifdef HAVE_Z3
                    , NULL
#endif
                   };
        int conc;
        int v = cond_eval(S, di.cc, &conc);
        if (conc) r.conc = v ? 1 : 0;
#ifdef HAVE_Z3
        else {
            Z3_ast f = NULL;
            switch (di.cc) {
            case 4: f = S->fl_expr[FL_ZF]; break;
            case 5: f = Z3_mk_not(S->ctx, S->fl_expr[FL_ZF]); break;
            case 2: f = S->fl_expr[FL_CF]; break;
            case 3: f = Z3_mk_not(S->ctx, S->fl_expr[FL_CF]); break;
            case 8: f = S->fl_expr[FL_SF]; break;
            case 9: f = Z3_mk_not(S->ctx, S->fl_expr[FL_SF]); break;
            case 12: f = Z3_mk_xor(S->ctx, S->fl_expr[FL_SF], S->fl_expr[FL_OF]); break;
            case 13: f = Z3_mk_not(S->ctx,
                          Z3_mk_xor(S->ctx, S->fl_expr[FL_SF], S->fl_expr[FL_OF])); break;
            default: f = NULL; break;
            }
            if (f) {
                Z3_ast e = Z3_mk_ite(S->ctx, f,
                                     Z3_mk_unsigned_int64(S->ctx, 1, S->bv8),
                                     Z3_mk_unsigned_int64(S->ctx, 0, S->bv8));
                sx_set_expr(S, &r, sx_zext64(S, e, 1));
            } else {
                r.conc = v;
            }
        }
#endif
        sx_write_op(S, &di, 0, r, addr, di.len);
        return 1;
    }
    case VDEC_INS_CMOVCC: {
        int conc;
        int v = cond_eval(S, di.cc, &conc);
        if (conc && v) {
            SymVal a = sx_read_op(S, &di, 1, addr, di.len);
            if (S->stopped) return 0;
            sx_write_op(S, &di, 0, a, addr, di.len);
        } else if (!conc) {

            if (jcc_taken) {
                SymVal a = sx_read_op(S, &di, 1, addr, di.len);
                if (S->stopped) return 0;
                sx_write_op(S, &di, 0, a, addr, di.len);
            }
        }
        return 1;
    }

    case VDEC_INS_PUSH: {
        SymVal a = sx_read_op(S, &di, 0, addr, di.len);
        if (S->stopped) return 0;
        DWORD64 rsp = S->reg[4].conc - 8;
        SymVal sp = {0, rsp
#ifdef HAVE_Z3
                     , NULL
#endif
                    };
        (void)sp;
        S->reg[4].conc = rsp;
        OpView mv;
        memset(&mv, 0, sizeof(mv));
        mv.is_mem = 1; mv.base = 4; mv.size = 8;

        BYTE buf[8];
        for (int i = 0; i < 8; i++) buf[i] = (BYTE)((a.conc >> (8 * i)) & 0xFF);
        if (S->wr_count < 512) {
            S->wr[S->wr_count].addr = rsp;
            S->wr[S->wr_count].val = a.conc;
            S->wr[S->wr_count].size = 8;
            S->wr[S->wr_count].addr_sym = 0;
            S->wr[S->wr_count].val_sym = a.sym;
#ifdef HAVE_Z3
            int vm2 = 0;
            for (int g = 0; g < 16; g++) {
                if (!S->seed_expr[g]) continue;
                if (a.sym && sx_depends(S->ctx, a.expr, S->seed_expr[g]))
                    vm2 |= 1 << g;
            }
            S->wr[S->wr_count].val_deps = vm2;
#else
            S->wr[S->wr_count].val_deps = 0;
#endif
            S->wr[S->wr_count].addr_deps = 0;
            S->wr_count++;
        }
        sx_mem_write_raw(S, rsp, buf, 8);
#ifdef HAVE_Z3
        for (int i = 0; i < 8; i++) {
            Z3_ast by = a.sym
                ? sx_extract(S, a.expr, 8 * i + 7, 8 * i)
                : sx_mk_num8(S, buf[i]);
            sx_shadow_set(S, rsp + (DWORD64)i, buf[i], by);
            S->mem_arr = Z3_mk_store(S->ctx, S->mem_arr,
                                     sx_mk_num64(S, rsp + (DWORD64)i), by);
        }
#endif
        return 1;
    }
    case VDEC_INS_POP: {
        DWORD64 rsp = S->reg[4].conc;
        SymVal v = {0, 0
#ifdef HAVE_Z3
                    , NULL
#endif
                   };
        BYTE buf[8];
        if (!sx_mem_read(S, rsp, buf, 8)) {
            snprintf(S->stop_reason, sizeof(S->stop_reason),
                     "pop: stack read failed @%llx",
                     (unsigned long long)rsp);
            S->stopped = 1;
            return 0;
        }
        DWORD64 x = 0;
        for (int i = 0; i < 8; i++) x |= (DWORD64)buf[i] << (8 * i);
        v.conc = x;
#ifdef HAVE_Z3
        int any = 0;
        SymByte *sb[8];
        for (int i = 0; i < 8; i++) {
            sb[i] = sx_shadow_find(S, rsp + (DWORD64)i);
            if (sb[i] && sb[i]->expr) any = 1;
        }
        if (any) {
            Z3_ast acc = NULL;
            for (int i = 7; i >= 0; i--) {
                Z3_ast be = sb[i] && sb[i]->expr
                    ? sb[i]->expr
                    : sx_mk_num8(S, sb[i] ? sb[i]->val : buf[i]);
                acc = acc ? Z3_mk_concat(S->ctx, acc, be) : be;
            }
            sx_set_expr(S, &v, acc);
        }
#endif
        S->reg[4].conc = rsp + 8;
        sx_write_op(S, &di, 0, v, addr, di.len);
        return 1;
    }
    case VDEC_INS_PUSHF: {
        DWORD64 rsp = S->reg[4].conc - 8;
        BYTE buf[8];
        DWORD64 e = vmsx_eflags(S);
        for (int i = 0; i < 8; i++) buf[i] = (BYTE)((e >> (8 * i)) & 0xFF);
        sx_mem_write_raw(S, rsp, buf, 8);
        S->reg[4].conc = rsp;
        return 1;
    }
    case VDEC_INS_POPF: {
        DWORD64 rsp = S->reg[4].conc;
        BYTE buf[8];
        if (!sx_mem_read(S, rsp, buf, 8)) { S->stopped = 1; return 0; }
        DWORD64 e = 0;
        for (int i = 0; i < 8; i++) e |= (DWORD64)buf[i] << (8 * i);
        vmsx_set_eflags(S, (unsigned int)e);
        S->reg[4].conc = rsp + 8;
        return 1;
    }
    case VDEC_INS_LEAVE: {
        S->reg[4].conc = S->reg[5].conc;
        SymVal v = {0, 0
#ifdef HAVE_Z3
                    , NULL
#endif
                   };
        BYTE buf[8];
        if (!sx_mem_read(S, S->reg[4].conc, buf, 8)) { S->stopped = 1; return 0; }
        DWORD64 x = 0;
        for (int i = 0; i < 8; i++) x |= (DWORD64)buf[i] << (8 * i);
        v.conc = x;
        S->reg[4].conc += 8;
        S->reg[5] = v;
        return 1;
    }
    case VDEC_INS_RET_: {
        SymVal t = {0, 0
#ifdef HAVE_Z3
                    , NULL
#endif
                   };
        BYTE buf[8];
        if (!sx_mem_read(S, S->reg[4].conc, buf, 8)) { S->stopped = 1; return 0; }
        DWORD64 x = 0;
        for (int i = 0; i < 8; i++) x |= (DWORD64)buf[i] << (8 * i);
        t.conc = x;
        S->reg[4].conc += 8;
        S->jump = t;
        S->have_jump = 1;
        S->stopped = 1;
        snprintf(S->stop_reason, sizeof(S->stop_reason), "ret replayed");
        return 1;
    }

    case VDEC_INS_CDQ: {
        int sf = (int)((S->reg[0].conc >> 31) & 1);
        SymVal v = {0, sf ? 0xFFFFFFFFULL : 0
#ifdef HAVE_Z3
                     , NULL
#endif
                    };
        S->reg[2] = v;
        return 1;
    }
    case VDEC_INS_CDQE: {
        int sf = (int)((S->reg[0].conc >> 31) & 1);
        SymVal v = S->reg[0];
        if (!v.sym) {
            DWORD64 x = S->reg[0].conc & 0xFFFFFFFFULL;
            if (sf) x |= 0xFFFFFFFF00000000ULL;
            v.conc = x;
        }
        S->reg[0] = v;
        return 1;
    }
    case VDEC_INS_CWDE: {
        int sf = (int)((S->reg[0].conc >> 15) & 1);
        DWORD64 x = S->reg[0].conc & 0xFFFF;
        if (sf) x |= 0xFFFFFFFFFFFF0000ULL;
        SymVal v = {0, x
#ifdef HAVE_Z3
                    , NULL
#endif
                   };
        S->reg[0] = v;
        return 1;
    }
    case VDEC_INS_RDTSC: {

        SymVal v = {0, 0x1000
#ifdef HAVE_Z3
                    , NULL
#endif
                   };
        S->reg[0] = v;
        SymVal hi = {0, 0x1
#ifdef HAVE_Z3
                     , NULL
#endif
                    };
        S->reg[2] = hi;
        return 1;
    }
    case VDEC_INS_MUL: {
        OpView dv;
        op_view(&di, 0, &dv);
        SymVal a = sx_read_op(S, &di, 0, addr, di.len);
        if (S->stopped) return 0;
        int size = dv.size ? dv.size : 8;
        if (a.sym) {
            snprintf(S->stop_reason, sizeof(S->stop_reason),
                     "symbolic mul not modeled");
            S->stopped = 1;
            return 0;
        }
        unsigned __int128 p = (unsigned __int128)a.conc *
                              (unsigned __int128)S->reg[0].conc;
        DWORD64 lo = (DWORD64)(p & 0xFFFFFFFFFFFFFFFFULL);
        DWORD64 hi = (DWORD64)(p >> 64);
        if (size == 4) { hi = lo >> 32; lo &= 0xFFFFFFFFULL; }
        SymVal l = {0, lo
#ifdef HAVE_Z3
                    , NULL
#endif
                   };
        SymVal h = {0, hi
#ifdef HAVE_Z3
                    , NULL
#endif
                   };
        S->reg[0] = l;
        S->reg[2] = h;
        int cf_of = (hi != 0);
        sx_fl_conc_set(S, FL_CF, cf_of);
        sx_fl_conc_set(S, FL_OF, cf_of);
        return 1;
    }
    case VDEC_INS_IMUL: {
        SymVal a, b;
        DWORD64 b_conc;
        if (di.op_count >= 3) {
            a = sx_read_op(S, &di, 1, addr, di.len);
            b = sx_read_op(S, &di, 2, addr, di.len);
            b_conc = b.conc;
        } else {
            a = sx_read_op(S, &di, 0, addr, di.len);
            b = sx_read_op(S, &di, 1, addr, di.len);
            b_conc = b.conc;
        }
        if (S->stopped) return 0;
        SymVal r;
        r.sym = 0;
        r.conc = (DWORD64)((int64_t)a.conc * (int64_t)b_conc);
#ifdef HAVE_Z3
        r.expr = NULL;
        if (a.sym || b.sym) {


            Z3_ast ea = sx_trunc(S, sx_val_expr(S, &a), 8);
            Z3_ast eb = sx_trunc(S, sx_val_expr(S, &b), 8);
            sx_set_expr(S, &r, Z3_mk_bvmul(S->ctx, ea, eb));
            S->fl_sym[FL_CF] = 0;
            S->fl_sym[FL_OF] = 0;
        }
#endif
        sx_write_op(S, &di, 0, r, addr, di.len);
        return 1;
    }

    case VDEC_INS_JCC_: {
        int conc;
        int v = cond_eval(S, di.cc, &conc);
#ifdef HAVE_Z3
        if (getenv("VMC_DEBUG5") && addr >= 0x140014c00 && addr < 0x140014d00)
            printf("[vmc-jcc] @%llx cc=%d conc=%d fl_sym: CF=%d ZF=%d SF=%d "
                   "OF=%d PF=%d AF=%d cb=%d\n",
                   (unsigned long long)addr, di.cc, conc,
                   S->fl_sym[FL_CF], S->fl_sym[FL_ZF], S->fl_sym[FL_SF],
                   S->fl_sym[FL_OF], S->fl_sym[FL_PF], S->fl_sym[FL_AF],
                   S->branch_cb ? 1 : 0);
        if (S->branch_cb) {
            Z3_ast cond_ast = NULL;
            if (!conc) cond_ast = sx_cond_expr(S, di.cc);
            int (*cb)(void *, void *, DWORD64, int) =
                (int (*)(void *, void *, DWORD64, int))S->branch_cb;
            int r = cb(S->branch_ud, (void *)cond_ast, addr, jcc_taken);
            if (r) S->cb_stop = 1;
        }
#endif
        if (conc && v != jcc_taken) {
            snprintf(S->stop_reason, sizeof(S->stop_reason),
                     "jcc divergence @%llx (recorded=%d evaluated=%d)",
                     (unsigned long long)addr, jcc_taken, v);
            S->diverged = 1;
            S->stopped = 1;
            return 0;
        }

        return 1;
    }
    case VDEC_INS_JMP_: {
        if (di.is_indirect) {
            SymVal t = sx_read_op(S, &di, 0, addr, di.len);
            if (S->stopped) return 0;
            S->jump = t;
            S->have_jump = 1;
            S->stopped = 1;
            snprintf(S->stop_reason, sizeof(S->stop_reason), "dispatch jump");
            return 1;
        }
        return 1;
    }
    case VDEC_INS_CALL_: {

        SymVal t = sx_read_op(S, &di, 0, addr, di.len);
        if (S->stopped) return 0;
        S->jump = t;
        S->have_jump = 1;
        S->stopped = 1;
        snprintf(S->stop_reason, sizeof(S->stop_reason), "call boundary");
        return 1;
    }

    default:
        snprintf(S->stop_reason, sizeof(S->stop_reason),
                 "unsupported insn %s @%llx",
                 di.mnemonic ? di.mnemonic : "?",
                 (unsigned long long)addr);
        S->stopped = 1;
        return 0;
    }
}



int  vmsx_jump_symbolic(VmSymState *S) { return S->jump.sym; }
DWORD64 vmsx_jump_target(VmSymState *S) { return S->jump.conc; }
int vmsx_stopped(VmSymState *S) { return S->stopped; }
int vmsx_concolic_stopped(VmSymState *S) { return S->cb_stop; }

void vmsx_continue(VmSymState *S)
{



    if (S->stopped &&
        (strcmp(S->stop_reason, "dispatch jump") == 0 ||
         strcmp(S->stop_reason, "call boundary") == 0 ||
         strcmp(S->stop_reason, "ret replayed") == 0)) {
        S->stopped = 0;
        S->stop_reason[0] = '\0';
    }
}

void vmsx_set_branch_cb(VmSymState *S, void *cb, void *ud)
{
    S->branch_cb = cb;
    S->branch_ud = ud;
}

#ifdef HAVE_Z3
void *vmsx_seed_mem_byte(VmSymState *S, DWORD64 addr, const char *name)
{
    Z3_symbol n = Z3_mk_string_symbol(S->ctx, name);
    Z3_ast k = Z3_mk_const(S->ctx, n, S->bv8);
    sx_shadow_set(S, addr, 0, k);
    S->last_seed_ast = (void *)k;
    return (void *)k;
}
#else
void *vmsx_seed_mem_byte(VmSymState *S, DWORD64 addr, const char *name)
{
    (void)S; (void)addr; (void)name;
    return NULL;
}
#endif
int vmsx_diverged(VmSymState *S) { return S->diverged; }
int vmsx_have_jump(VmSymState *S) { return S->have_jump; }

int vmsx_write_count(VmSymState *S) { return S->wr_count; }
int vmsx_load_count(VmSymState *S) { return S->ldr_count; }
int vmsx_load_at(VmSymState *S, int i, DWORD64 *addr, DWORD64 *val, int *size)
{
    if (i < 0 || i >= S->ldr_count) return 0;
    if (addr) *addr = S->ldr[i].addr;
    if (val) *val = S->ldr[i].val;
    if (size) *size = S->ldr[i].size;
    return 1;
}

int vmsx_write_at(VmSymState *S, int i, DWORD64 *addr, DWORD64 *val,
                  int *symbolic_addr)
{
    if (i < 0 || i >= S->wr_count) return 0;
    if (addr) *addr = S->wr[i].addr;
    if (val) *val = S->wr[i].val;
    if (symbolic_addr) *symbolic_addr = S->wr[i].addr_sym;
    return 1;
}

int vmsx_write_deps(VmSymState *S, int i, int *addr_deps, int *val_deps)
{
    if (i < 0 || i >= S->wr_count) return 0;
    if (addr_deps) *addr_deps = S->wr[i].addr_deps;
    if (val_deps) *val_deps = S->wr[i].val_deps;
    return 1;
}

int vmsx_has_symbolic_store_addr(VmSymState *S) { return S->st_addr_sym; }
int vmsx_has_symbolic_load_addr(VmSymState *S) { return S->rd_addr_sym; }

int vmsx_jump_depends_on(VmSymState *S, int reg)
{
#ifdef HAVE_Z3
    if (!S->jump.sym || reg < 0 || reg > 15) return 0;
    return sx_depends(S->ctx, S->jump.expr, S->seed_expr[reg]);
#else
    (void)S; (void)reg;
    return 0;
#endif
}

int vmsx_mem_depends_on(VmSymState *S, int reg)
{
#ifdef HAVE_Z3
    if (reg < 0 || reg > 15 || !S->seed_expr[reg]) return 0;
    for (int i = 0; i < S->wr_count; i++) {
        if (S->wr[i].addr_sym) return 1;
        if (S->wr[i].val_sym) {

            return 1;
        }
    }
    return S->rd_addr_sym || S->st_addr_sym;
#else
    (void)S; (void)reg;
    return 0;
#endif
}

const char *vmsx_jump_expr_str(VmSymState *S)
{
#ifdef HAVE_Z3
    if (!S->jump.sym) return NULL;
    return Z3_ast_to_string(S->ctx, S->jump.expr);
#else
    (void)S;
    return NULL;
#endif
}



struct VmsReplay {
    VmpEmulator *e;
    VmRecorder  *r;
    DWORD64 next_write;
    DWORD64 last_seq;
    char pe_path[MAX_PATH];
};

static VmpEmulator *replay_make_emu(VmsReplay *rp, const char *pe_path)
{
    VmpEmulator *e = vmp_emu_create(pe_path, 4000000);
    if (!e) return NULL;
    if (rp && rp->r && rp->r->live_dump_path[0]) {
        if (!vmp_snapshot_load(e, rp->r->live_dump_path,
                               rp->r->live_sidecar_path[0]
                                   ? rp->r->live_sidecar_path : NULL, NULL)) {
            printf("[!] replay: live snapshot load failed, replay uses file image\n");
        }
    }
    return e;
}

VmsReplay *vms_replay_open(VmRecorder *r, const char *pe_path)
{
    if (!r) return NULL;
    VmsReplay *rp = (VmsReplay *)calloc(1, sizeof(VmsReplay));
    if (!rp) return NULL;
    rp->r = r;
    rp->last_seq = 0;
    snprintf(rp->pe_path, sizeof(rp->pe_path), "%s", pe_path);
    rp->e = replay_make_emu(rp, pe_path);
    if (!rp->e) {
        free(rp);
        return NULL;
    }
    return rp;
}

void vms_replay_close(VmsReplay *rp)
{
    if (!rp) return;
    if (rp->e) vmp_emu_destroy(rp->e);
    free(rp);
}

VmpEmulator *vms_replay_emu(VmsReplay *rp) { return rp ? rp->e : NULL; }
DWORD64 vms_replay_image_base(VmsReplay *rp)
{
    return (rp && rp->e) ? rp->e->img.image_base : 0;
}

int vms_replay_seek(VmsReplay *rp, DWORD64 seq)
{
    if (!rp) return 0;


    if (seq + 1 < rp->last_seq) {
        VmpEmulator *ne = replay_make_emu(rp, rp->pe_path);
        if (!ne) return 0;
        vmp_emu_destroy(rp->e);
        rp->e = ne;
        rp->next_write = 0;
    }
    rp->last_seq = seq;
    while (rp->next_write < rp->r->write_count &&
           rp->r->writes[rp->next_write].seq <= seq) {
        VmTrWrite *w = &rp->r->writes[rp->next_write];
        if (!w->partial && w->size) {
            vmp_emu_ensure_mem(rp->e, w->addr, w->size);
            vmp_emu_write_mem(rp->e, w->addr, &w->value, w->size);
        }
        rp->next_write++;
    }
    return 1;
}

int vms_replay_read(void *ud, DWORD64 addr, BYTE *buf, int n)
{
    VmsReplay *rp = (VmsReplay *)ud;
    if (!rp || !rp->e) return 0;

    return vmp_emu_read_mem(rp->e, addr, buf, (size_t)n) ? 1 : 0;
}
