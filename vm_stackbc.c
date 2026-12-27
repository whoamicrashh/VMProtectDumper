/* ---------------------------------------------------------------------------
 * vm_stackbc.c — VM-stack model for stack-carried (poly) bytecode,
 * full P2.5: trace-driven program reconstruction + validation.
 *
 * VMProtect 3.x ultra "poly" builds carry the whole bytecode context on the
 * machine stack: there is no selector table and no static VIP stream, so the
 * handler-table P2.5 decode (vm_pseudocode.c vmp_run) does not apply. Here the
 * program is reconstructed the only honest way that shape allows: from the
 * recorded execution chain itself.
 *
 *   1. every handler execution is replayed symbolically (vms_instance_sem)
 *      and mapped to stack-machine ops with per-instance operands taken from
 *      the write journal / the replayed load list;
 *   2. a symbolic operand stack mirrors the machine VM stack cell-by-cell
 *      (self-checked against the journal after every op; mismatches self-
 *      heal by pinning the journal value and are counted as degraded ops);
 *   3. VM register-file variables vN = fixed ctx slots; a slot that is read
 *      before the chain ever writes it is seeded from the journal;
 *   4. register-carried values (native call returns, memory loads, ctx reads)
 *      are bound into expressions by value provenance — the first later store
 *      carrying the same value inherits the source expression;
 *   5. repeated handler periods become for-loops (iteration count proven by
 *      the trace; per-iteration immediates must fit constant or arithmetic
 *      progressions, otherwise the run is left unrolled);
 *   6. the emitted C is compiled and executed, and every vN assignment is
 *      compared step-by-step with the recorded journal — call results and
 *      loads are pinned to their recorded values, so this is a deterministic
 *      replay proof of the recovered program for the recorded execution.
 *
 * Output: devirtualized_pseudocode.c + vm_stack_model.json
 * --------------------------------------------------------------------------- */

#include "vm_devirt.h"
#include "smtengine.h"
#include <stdlib.h>
#include <string.h>

#define SBC_MAX_OPS   (64 * 1024)
#define SBC_MAX_INST  262144
#define SBC_MAX_RUNS  1024
#define SBC_MAX_TOK    32
#define SBC_MAX_CELLS  512
#define SBC_MAX_CALLS 32768
#define SBC_MAX_LOADS 16384
#define SBC_MAX_ASSIGN 32768
#define SBC_MAX_SLOTS  128
#define SBC_MAX_SEGS   256
#define SBC_MEM_HASH   (1 << 17)

enum {
    SB_NOP = 0, SB_PUSH, SB_LOAD, SB_VCALL, SB_POP_REG, SB_SET_REG,
    SB_BINOP, SB_CMP, SB_STORE, SB_BRANCH, SB_VMEXIT, SB_ADD_VSP,
};

static const char *sb_bin_syms[9] = {
    "+", "-", "^", "&", "|", "*", "rol", "<<", ">>"
};

typedef struct {
    int      op;
    int      slot;
    DWORD64  val;
    int      binop;
    DWORD64  a, b;
    DWORD64  ld_addr;
    int      ld_size;
    DWORD64  call_target;   /* absolute VA */
    DWORD64  call_rva;      /* target - image base (for comments) */
    DWORD64  call_ret;
    int      call_idx;
    int      ld_idx;
    DWORD64  handler_rva;
    int      inst;
    DWORD64  vsp_in, vsp_out;
    int      flag, flag_side;
    int      cond_kind;     /* SB_BRANCH: 0 = byte slot, 2 = entry eflags */
    char     expr_a[200];   /* SB_CMP: left operand expression */
    char     expr_b[200];   /* SB_CMP: right operand expression */
    int      expr_kind;     /* 0 = const/pin, 1 = provenance-bound */
    char     expr[200];
    int      seg;
} SbcOp;

typedef struct {
    SbcOp    ops[SBC_MAX_OPS];
    int      n;
    struct { DWORD64 target, ret; } calls[SBC_MAX_CALLS];
    int      calls_n;
    struct { DWORD64 addr, val; int size; } lds[SBC_MAX_LOADS];
    int      lds_n;
    struct { int start, period, reps, structured; } runs[SBC_MAX_RUNS];
    int      runs_n;
    int      inst_n;
    DWORD64  inst_rva[SBC_MAX_INST];
    int      inst_op_first[SBC_MAX_INST];
    struct { int slot; DWORD64 val; } assigns[SBC_MAX_ASSIGN];
    int      assigns_n;
    int      assigns_full;
    /* per-segment first-read seeds: every VM entry is a fresh function with
       its own register-file state (the caller/native code may rewrite slots
       between entries, and callees rewrite them mid-chain) */
    DWORD64  seg_seed[SBC_MAX_SEGS][SBC_MAX_SLOTS];
    int      seg_seedhave[SBC_MAX_SEGS][SBC_MAX_SLOTS];
    int      seg_slot_seen[SBC_MAX_SEGS][SBC_MAX_SLOTS];
    /* current known slot value within the segment (for sync-on-read) */
    DWORD64  slot_cur[SBC_MAX_SLOTS];
    int      slot_cur_valid[SBC_MAX_SLOTS];
    int      seg_n;
    int      ops_degraded;
    int      ops_bound;
    DWORD64  image_base;
    char     reason[192];
} SbcProg;

/* ---- incremental journal memory state --------------------------------------
   Back-reads of the write journal ("value of [addr] at window start") are the
   hottest operation of the decode (every op verifies against the journal).
   The windows advance monotonically, so a hash of addr->latest-applied qword
   write is maintained incrementally: apply writes up to the current window,
   then every lookup is O(1). Equivalent to sb_jread_back(journal, window). */

typedef struct {
    DWORD64 addr;
    DWORD64 val;
    int     used;
} SbMemEnt;

typedef struct {
    SbMemEnt e[SBC_MEM_HASH];
    DWORD64 applied;      /* write cursor: all writes < applied are in */
} SbMem;

static DWORD64 sb_mem_hash(DWORD64 addr)
{
    DWORD64 h = addr >> 3;
    h *= 0x9E3779B97F4A7C15ULL;
    return h & (SBC_MEM_HASH - 1);
}

static void sb_mem_apply(SbMem *M, VmRecorder *r, DWORD64 upto)
{
    if (!r) return;
    while (M->applied < upto && M->applied < r->write_count) {
        VmTrWrite *w = &r->writes[M->applied];
        if (!w->partial && w->size == 8) {
            DWORD64 h = sb_mem_hash(w->addr);
            while (M->e[h].used && M->e[h].addr != w->addr)
                h = (h + 1) & (SBC_MEM_HASH - 1);
            M->e[h].used = 1;
            M->e[h].addr = w->addr;
            M->e[h].val = w->value;
        }
        M->applied++;
    }
}

static int sb_mem_get(SbMem *M, DWORD64 addr, DWORD64 *val)
{
    DWORD64 h = sb_mem_hash(addr);
    while (M->e[h].used) {
        if (M->e[h].addr == addr) {
            *val = M->e[h].val;
            return 1;
        }
        h = (h + 1) & (SBC_MEM_HASH - 1);
    }
    return 0;
}

/* forward read inside the current window (short linear scan) */
static DWORD64 sb_jread_fwd(VmRecorder *r, DWORD64 from, DWORD64 to_excl,
                            DWORD64 addr, int *found)
{
    *found = 0;
    for (DWORD64 w = from; w < to_excl && w < r->write_count; w++) {
        VmTrWrite *t = &r->writes[w];
        if (t->size == 8 && !t->partial && t->addr == addr) {
            *found = 1;
            return t->value;
        }
    }
    return 0;
}

/* binop proof for one instance; bitset over sb_bin_syms (journal-based) */
static int sb_binop_alive(SbMem *M, VmRecorder *r, VmHandlerExec *x,
                          DWORD64 *va, DWORD64 *vb, DWORD64 *vr)
{
    int fa = 0, fb = 0, fr = 0;
    *va = 0; *vb = 0; *vr = 0;
    if (!sb_mem_get(M, x->vsp_in - 8, va)) return 0;
    fa = 1;
    if (!sb_mem_get(M, x->vsp_in - 16, vb)) return 0;
    fb = 1;
    *vr = sb_jread_fwd(r, x->write_idx_first, x->write_idx_last,
                       x->vsp_out - 8, &fr);
    if (!fr) return 0;
    int alive = 0;
    if (*va + *vb == *vr) alive |= 1 << 0;
    if (*vb - *va == *vr) alive |= 1 << 1;
    if ((*va ^ *vb) == *vr) alive |= 1 << 2;
    if ((*va & *vb) == *vr) alive |= 1 << 3;
    if ((*va | *vb) == *vr) alive |= 1 << 4;
    if (*va * *vb == *vr) alive |= 1 << 5;
    for (int sh = 1; sh < 64; sh++) {
        DWORD64 rr = (*va << sh) | (*va >> (64 - sh));
        if (rr == *vr) { alive |= 1 << 6; break; }
    }
    if (*vb != 0 && *va < (1ULL << 63) && (*va << (*vb & 63)) == *vr)
        alive |= 1 << 7;
    if (*va != 0 && (*va >> (*vb & 63)) == *vr) alive |= 1 << 8;
    return alive;
}

/* binary search: first ctrl entry with seq > s */
static DWORD64 sb_ctrl_first_after(VmRecorder *r, DWORD64 s)
{
    DWORD64 lo = 0, hi = r->ctrl_count;
    while (lo < hi) {
        DWORD64 mid = lo + (hi - lo) / 2;
        if (r->ctrl[mid].seq <= s) lo = mid + 1;
        else hi = mid;
    }
    return lo;
}

/* pair a call with the ret returning from it (depth-matched, from cursor) */
static DWORD64 sb_call_ret(VmRecorder *r, DWORD64 call_seq)
{
    int depth = 0;
    for (DWORD64 c = sb_ctrl_first_after(r, call_seq); c < r->ctrl_count; c++) {
        VmTrCtrl *k = &r->ctrl[c];
        if (k->kind == VMTR_CTRL_CALL || k->kind == VMTR_CTRL_CALL_IND) {
            depth++;
        } else if (k->kind == VMTR_CTRL_RET) {
            if (depth == 0) return k->regs[0];
            depth--;
        }
    }
    return 0;
}

/* ---- the symbolic operand stack (mirrors the machine VM stack) ------------ */

typedef struct {
    DWORD64 addr;
    DWORD64 val;
    char    expr[224];
    int     bound;
} SbCell;

typedef struct {
    SbCell cells[SBC_MAX_CELLS];
    int    n;
    DWORD64 top;
} SbStack;

static void sbs_reset(SbStack *s, DWORD64 top)
{
    s->n = 0;
    s->top = top;
}

static void sbs_write_cell(SbStack *s, DWORD64 addr, DWORD64 val,
                           const char *expr, int bound)
{
    if (addr >= s->top) {          /* in-place update of a live cell */
        for (int i = 0; i < s->n; i++) {
            if (s->cells[i].addr == addr) {
                s->cells[i].val = val;
                snprintf(s->cells[i].expr, sizeof(s->cells[i].expr),
                         "%s /* in-place store, pinned */", expr);
                s->cells[i].bound = 0;
                return;
            }
        }
        return;
    }
    if (s->n >= SBC_MAX_CELLS) {
        for (int i = SBC_MAX_CELLS - 1; i > 0; i--) s->cells[i] = s->cells[i - 1];
        s->n = SBC_MAX_CELLS - 1;
    }
    for (int i = s->n; i > 0; i--) s->cells[i] = s->cells[i - 1];
    s->cells[0].addr = addr;
    s->cells[0].val = val;
    snprintf(s->cells[0].expr, sizeof(s->cells[0].expr), "%s", expr);
    s->cells[0].bound = bound;
    s->n++;
    s->top = addr;
}

static int sbs_pop(SbStack *s, SbCell *out)
{
    if (s->n <= 0) return 0;
    *out = s->cells[0];
    s->top = s->cells[0].addr + 8;
    for (int i = 0; i < s->n - 1; i++) s->cells[i] = s->cells[i + 1];
    s->n--;
    return 1;
}

static SbCell *sbs_at(SbStack *s, DWORD64 addr)
{
    for (int i = 0; i < s->n; i++)
        if (s->cells[i].addr == addr) return &s->cells[i];
    return NULL;
}

static void sbs_set_top(SbStack *s, DWORD64 new_top, SbMem *M)
{
    while (s->top < new_top) {
        SbCell c;
        if (!sbs_pop(s, &c)) s->top += 8;
    }
    while (s->top > new_top) {
        DWORD64 addr = s->top - 8;
        DWORD64 v = 0;
        sb_mem_get(M, addr, &v);
        char e[48];
        snprintf(e, sizeof(e), "%lluULL", (unsigned long long)v);
        sbs_write_cell(s, addr, v, e, 0);
    }
}

/* ---- value provenance tokens ----------------------------------------------- */

typedef struct {
    char    expr[200];
    DWORD64 val;
    int     used;
    DWORD64 born;      /* op index at creation: tokens expire */
    int     op;        /* op index of the source (call/load) for marking */
} SbTok;

typedef struct {
    SbTok t[SBC_MAX_TOK];
    int   n;
} SbTokens;

static void sbtok_add(SbTokens *T, const char *expr, DWORD64 val,
                      DWORD64 born)
{
    if (T->n >= SBC_MAX_TOK) {
        for (int i = 0; i < SBC_MAX_TOK - 1; i++) T->t[i] = T->t[i + 1];
        T->n = SBC_MAX_TOK - 1;
    }
    snprintf(T->t[T->n].expr, sizeof(T->t[T->n].expr), "%s", expr);
    T->t[T->n].val = val;
    T->t[T->n].used = 0;
    T->t[T->n].born = born;
    T->t[T->n].op = (int)born - 1;   /* the op created just before us */
    T->n++;
}

static int sbtok_bind(SbTokens *T, DWORD64 val, char *out, size_t out_sz,
                      DWORD64 now, SbcProg *P)
{
    for (int i = 0; i < T->n; i++) {
        if (T->t[i].used || T->t[i].val != val) continue;
        /* fresh tokens only: a stale token whose value matches by accident
           must not steal the binding (zero values are extra restricted) */
        DWORD64 age = now - T->t[i].born;
        DWORD64 max_age = (val == 0) ? 8 : 256;
        if (age > max_age) continue;
        T->t[i].used = 1;
        snprintf(out, out_sz, "%s", T->t[i].expr);
        if (P && T->t[i].op >= 0 && T->t[i].op < P->n)
            P->ops[T->t[i].op].expr_kind = 1;   /* source consumed */
        return 1;
    }
    return 0;
}

/* ---- helpers --------------------------------------------------------------- */

static SbcOp *sbc_new(SbcProg *P, int op, VmHandlerExec *x, int inst)
{
    if (P->n >= SBC_MAX_OPS) return NULL;
    SbcOp *o = &P->ops[P->n++];
    memset(o, 0, sizeof(*o));
    o->op = op;
    o->handler_rva = x ? x->handler_rva : 0;
    o->inst = inst;
    o->vsp_in = x ? x->vsp_in : 0;
    o->vsp_out = x ? x->vsp_out : 0;
    return o;
}

static const char *sb_hexs(DWORD64 v)
{
    static char b[8][24];
    static int i = 0;
    i = (i + 1) & 7;
    snprintf(b[i], sizeof(b[i]), "0x%llXULL", (unsigned long long)v);
    return b[i];
}

static void sb_record_assign(SbcProg *P, int slot, DWORD64 val)
{
    if (slot < 0 || slot >= SBC_MAX_SLOTS) return;
    if (P->assigns_n < SBC_MAX_ASSIGN) {
        P->assigns[P->assigns_n].slot = slot;
        P->assigns[P->assigns_n].val = val;
        P->assigns_n++;
    } else {
        P->assigns_full = 1;
    }
}

static int sb_branch_info(VmBranchInventory *br, DWORD64 rva,
                          int *is_br, DWORD64 *cond_addr, int *cond_kind)
{
    *is_br = 0;
    *cond_addr = 0;
    *cond_kind = 0;
    if (!br) return 0;
    for (int i = 0; i < br->count; i++) {
        if (br->br[i].handler_rva != rva) continue;
        *is_br = br->br[i].is_branch;
        *cond_addr = br->br[i].cond_addr;
        *cond_kind = br->br[i].cond_kind;
        return 1;
    }
    return 0;
}

static int sb_branch_side(VmBranchInventory *br, DWORD64 rva, int flag)
{
    if (!br) return -1;
    for (int i = 0; i < br->count; i++) {
        if (br->br[i].handler_rva != rva || !br->br[i].is_branch) continue;
        for (int s = 0; s < br->br[i].successors; s++)
            if ((int)(br->br[i].succ[s].value & 0xFF) == flag) return s;
        return -1;
    }
    return -1;
}

/* ============================================================================
 * decode: chain the per-instance effects into the op program
 * ==========================================================================*/

static int sbc_decode(VmRecorder *r, VmsReplay *rp, VmModel *m,
                     VmHandlerStats *h, VmSemanticsSet *sem,
                     VmBranchInventory *br, SbcProg *P)
{
    memset(P, 0, sizeof(*P));
    if (!r || !rp || !m || !h || !h->count) {
        snprintf(P->reason, sizeof(P->reason), "no handler chain recorded");
        return 0;
    }
    P->image_base = vms_replay_image_base(rp);

    static SbMem M;          /* 3 MB: keep off the stack */
    memset(&M, 0, sizeof(M));
    SbStack stk;
    SbTokens toks;
    memset(&toks, 0, sizeof(toks));
    sbs_reset(&stk, h->exec[0].vsp_in);
    int seg = 0;
    int seg_open = 0;
    DWORD64 ctrl_cursor = 0;  /* ctrl entries are seq-sorted */

    int bin_sym_of[512];
    for (int i = 0; i < 512; i++) bin_sym_of[i] = -1;
    for (int i = 0; i < sem->count && i < 512; i++) {
        if (!strncmp(sem->sem[i].pattern, "BINOP_", 6)) {
            const char *nm = sem->sem[i].pattern + 6;
            if (!strcmp(nm, "ADD")) bin_sym_of[i] = 0;
            else if (!strcmp(nm, "SUB")) bin_sym_of[i] = 1;
            else if (!strcmp(nm, "XOR")) bin_sym_of[i] = 2;
            else if (!strcmp(nm, "AND")) bin_sym_of[i] = 3;
            else if (!strcmp(nm, "OR"))  bin_sym_of[i] = 4;
            else if (!strcmp(nm, "MUL")) bin_sym_of[i] = 5;
            else if (!strcmp(nm, "ROL")) bin_sym_of[i] = 6;
            else if (!strcmp(nm, "SHL")) bin_sym_of[i] = 7;
            else if (!strcmp(nm, "SHR")) bin_sym_of[i] = 8;
        }
    }

    for (DWORD64 bi = 0; bi < h->count && bi < SBC_MAX_INST; bi++) {
        VmHandlerExec *x = &h->exec[bi];
        sb_mem_apply(&M, r, x->write_idx_first);
        /* advance the ctrl cursor to this window */
        while (ctrl_cursor < r->ctrl_count &&
               r->ctrl[ctrl_cursor].seq < (DWORD64)x->insn_first)
            ctrl_cursor++;

        VmInstSem is;
        if (!vms_instance_sem(r, rp, m, x, &is)) {
            snprintf(P->reason, sizeof(P->reason),
                     "instance replay failed @ 0x%llX",
                     (unsigned long long)x->handler_rva);
            return 0;
        }
        int inst = (int)bi;
        P->inst_rva[P->inst_n] = x->handler_rva;
        P->inst_op_first[P->inst_n] = P->n;
        P->inst_n++;

        if (!seg_open) {
            sbs_reset(&stk, x->vsp_in);
            toks.n = 0;
            for (int q = 0; q < SBC_MAX_SLOTS; q++) P->slot_cur_valid[q] = 0;
            seg_open = 1;
        }

        DWORD64 touched[16];
        int touched_n = 0;

        /* ---------------- exit ------------------------------------------- */
        if (is.own_ret) {
            SbcOp *o = sbc_new(P, SB_VMEXIT, x, inst);
            if (o) {
                o->val = x->exit_regs[0];
                o->seg = seg;
                char ex[224];
                int bound = 0;
                SbCell *c = sbs_at(&stk, x->vsp_in - 8);
                if (c && c->val == x->exit_regs[0] && c->bound) {
                    snprintf(ex, sizeof(ex), "%s", c->expr);
                    bound = 1;
                } else {
                    bound = sbtok_bind(&toks, x->exit_regs[0], ex, sizeof(ex),
                                       (DWORD64)P->n, P);
                }
                if (bound) {
                    o->expr_kind = 1;
                    snprintf(o->expr, sizeof(o->expr), "%s", ex);
                    P->ops_bound++;
                } else if (c && c->val == x->exit_regs[0]) {
                    snprintf(o->expr, sizeof(o->expr), "%s", c->expr);
                } else {
                    snprintf(o->expr, sizeof(o->expr), "%s",
                             sb_hexs(x->exit_regs[0]));
                }
            }
            if (seg < SBC_MAX_SEGS - 1) seg++;
            P->seg_n = seg;
            seg_open = 0;
            continue;
        }

        /* ---------------- native calls in the window ---------------------- */
        if (is.call_boundary) {
            for (DWORD64 c = ctrl_cursor; c < r->ctrl_count; c++) {
                VmTrCtrl *k = &r->ctrl[c];
                if (k->seq >= (DWORD64)(x->insn_first + x->insn_count))
                    break;
                if (k->kind != VMTR_CTRL_CALL && k->kind != VMTR_CTRL_CALL_IND)
                    continue;
                if (!k->has_next) continue;
                DWORD64 ret = sb_call_ret(r, k->seq);
                int ci = P->calls_n < SBC_MAX_CALLS ? P->calls_n++ : -1;
                if (ci < 0) break;
                P->calls[ci].target = k->next_addr;
                P->calls[ci].ret = ret;
                SbcOp *o = sbc_new(P, SB_VCALL, x, inst);
                if (!o) break;
                o->call_target = k->next_addr;
                o->call_rva = k->next_addr - P->image_base;
                o->call_ret = ret;
                o->call_idx = ci;
                char ex[96];
                snprintf(ex, sizeof(ex), "vmcall_%d(0x%llX)", ci,
                         (unsigned long long)o->call_rva);
                sbtok_add(&toks, ex, ret, (DWORD64)P->n);
            }
        }

        /* ---------------- semantic stores, journal order ------------------- */
        for (int s = 0; s < is.st_n; s++) {
            DWORD64 a = is.st_addr[s], v = is.st_val[s];
            int z = is.st_zone[s], sz = is.st_sz[s];

            if (z == VMIS_Z_CTX) {
                int slot = (int)((a - m->vm_ctx_base) / 8);
                int reads_top = 0;
                for (int l = 0; l < is.ld_n; l++)
                    if (is.ld_zone[l] == VMIS_Z_VSTACK &&
                        is.ld_addr[l] == x->vsp_in - 8)
                        reads_top = 1;
                SbcOp *o = sbc_new(P, reads_top ? SB_POP_REG : SB_SET_REG,
                                   x, inst);
                if (!o) break;
                o->slot = slot;
                o->val = v;
                if (reads_top) {
                    SbCell *c = sbs_at(&stk, x->vsp_in - 8);
                    if (c && c->val == v) {
                        snprintf(o->expr, sizeof(o->expr), "%s", c->expr);
                        o->expr_kind = c->bound ? 1 : 0;
                        if (c->bound) P->ops_bound++;
                    } else {
                        char ex[96];
                        if (sbtok_bind(&toks, v, ex, sizeof(ex),
                                      (DWORD64)P->n, P)) {
                            snprintf(o->expr, sizeof(o->expr), "%s", ex);
                            o->expr_kind = 1;
                            P->ops_bound++;
                        } else {
                            snprintf(o->expr, sizeof(o->expr), "%s",
                                     sb_hexs(v));
                            P->ops_degraded++;
                        }
                    }
                    SbCell dump;
                    sbs_pop(&stk, &dump);
                } else {
                    char ex[96];
                    if (sbtok_bind(&toks, v, ex, sizeof(ex),
                                  (DWORD64)P->n, P)) {
                        snprintf(o->expr, sizeof(o->expr), "%s", ex);
                        o->expr_kind = 1;
                        P->ops_bound++;
                    } else {
                        snprintf(o->expr, sizeof(o->expr), "%s", sb_hexs(v));
                    }
                }
                sb_record_assign(P, slot, v);
                P->seg_slot_seen[seg][slot] = 1;
                P->slot_cur[slot] = v;
                P->slot_cur_valid[slot] = 1;
                continue;
            }
            if (z == VMIS_Z_OTHER) {
                SbcOp *o = sbc_new(P, SB_STORE, x, inst);
                if (!o) break;
                o->ld_addr = a;
                o->val = v;
                SbCell *ca = sbs_at(&stk, x->vsp_in - 8);
                SbCell *cv = sbs_at(&stk, x->vsp_in - 16);
                char exa[224], exv[224];
                int ok_a = (ca && ca->val == a);
                int ok_v = (cv && cv->val == v);
                snprintf(exa, sizeof(exa), "%s",
                         ok_a ? ca->expr : sb_hexs(a));
                snprintf(exv, sizeof(exv), "%s",
                         ok_v ? cv->expr : sb_hexs(v));
                snprintf(o->expr, sizeof(o->expr), "*(u64*)(%s) = (%s)",
                         exa, exv);
                if (ok_a && ok_v) {
                    o->expr_kind = 1;
                    P->ops_bound++;
                } else {
                    P->ops_degraded++;
                }
                if (ok_a) { SbCell d; sbs_pop(&stk, &d); }
                if (ok_v) { SbCell d; sbs_pop(&stk, &d); }
                continue;
            }
            if (z == VMIS_Z_VSTACK) {
                if (touched_n < 16) touched[touched_n++] = a;
                if (sz == 1) {
                    /* byte store below the top: comparison flag */
                    SbcOp *o = sbc_new(P, SB_CMP, x, inst);
                    if (!o) break;
                    sb_mem_get(&M, x->vsp_in - 8, &o->a);
                    sb_mem_get(&M, x->vsp_in - 16, &o->b);
                    o->val = v;
                    o->ld_addr = a;   /* the byte slot this cmp result lives at */
                    char exa[224], exb[224];
                    SbCell *ca = sbs_at(&stk, x->vsp_in - 8);
                    SbCell *cb = sbs_at(&stk, x->vsp_in - 16);
                    if (ca && ca->val == o->a)
                        snprintf(exa, sizeof(exa), "%s", ca->expr);
                    else { snprintf(exa, sizeof(exa), "%s /*pin*/",
                                    sb_hexs(o->a)); P->ops_degraded++; }
                    if (cb && cb->val == o->b)
                        snprintf(exb, sizeof(exb), "%s", cb->expr);
                    else { snprintf(exb, sizeof(exb), "%s /*pin*/",
                                    sb_hexs(o->b)); P->ops_degraded++; }
                    snprintf(o->expr_a, sizeof(o->expr_a), "%s", exa);
                    snprintf(o->expr_b, sizeof(o->expr_b), "%s", exb);
                    snprintf(o->expr, sizeof(o->expr),
                             "cmp(%s, %s) -> 0x%02llX",
                             exa, exb, (unsigned long long)(v & 0xFF));
                    continue;
                }
                if (a < stk.top) {
                    SbcOp *o = sbc_new(P, SB_PUSH, x, inst);
                    if (!o) break;
                    o->val = v;
                    char ex[96];
                    if (sbtok_bind(&toks, v, ex, sizeof(ex),
                                  (DWORD64)P->n, P)) {
                        snprintf(o->expr, sizeof(o->expr), "%s", ex);
                        o->expr_kind = 1;
                        P->ops_bound++;
                    } else {
                        snprintf(o->expr, sizeof(o->expr), "%s", sb_hexs(v));
                    }
                    sbs_write_cell(&stk, a, v, o->expr, o->expr_kind);
                } else {
                    sbs_write_cell(&stk, a, v, sb_hexs(v), 0);
                    P->ops_degraded++;
                }
                continue;
            }
        }

        /* ---------------- register-carried values (loads) ----------------- */
        if (!strncmp(is.pattern, "VM_LOAD", 7) ||
            !strncmp(is.pattern, "READ_REG", 8)) {
            for (int l = 0; l < is.ld_n; l++) {
                DWORD64 la = is.ld_addr[l], lv = is.ld_val[l];
                int z = is.ld_zone[l];
                if (z == VMIS_Z_VSTACK || z == VMIS_Z_SCRATCH)
                    continue;   /* estack cells are tracked via stores */
                char ex[200];
                int li = -1;
                if (z == VMIS_Z_CTX) {
                    int slot = (int)((la - m->vm_ctx_base) / 8);
                    snprintf(ex, sizeof(ex), "v%d", slot);
                    if (slot >= 0 && slot < SBC_MAX_SLOTS) {
                        P->seg_slot_seen[seg][slot] = 1;
                        if (!P->slot_cur_valid[slot]) {
                            /* first touch of this slot in the segment:
                               its declaration is seeded from the journal */
                            P->slot_cur_valid[slot] = 1;
                            P->slot_cur[slot] = lv;
                            if (!P->seg_seedhave[seg][slot]) {
                                P->seg_seedhave[seg][slot] = 1;
                                P->seg_seed[seg][slot] = lv;
                            }
                        } else if (P->slot_cur[slot] != lv) {
                            /* the slot changed since the last VM-visible
                               write: native code (callee or the caller)
                               rewrote it. Sync it, journal-verbatim, so the
                               folding below stays value-true. */
                            SbcOp *so = sbc_new(P, SB_SET_REG, x, inst);
                            if (so) {
                                so->slot = slot;
                                so->val = lv;
                                so->binop = 1;   /* sync marker */
                                snprintf(so->expr, sizeof(so->expr), "%s",
                                         sb_hexs(lv));
                                sb_record_assign(P, slot, lv);
                                P->slot_cur[slot] = lv;
                            }
                        }
                    }
                } else {      /* VMIS_Z_OTHER: program memory load */
                    if (P->lds_n < SBC_MAX_LOADS) {
                        li = P->lds_n++;
                        P->lds[li].addr = la;
                        P->lds[li].val = lv;
                        P->lds[li].size = is.ld_sz[l] ? is.ld_sz[l] : 8;
                    }
                    snprintf(ex, sizeof(ex), "vm_ld_%d(0x%llX)",
                             li >= 0 ? li : 0,
                             (unsigned long long)(la - P->image_base));
                }
                SbcOp *o = sbc_new(P, SB_LOAD, x, inst);
                if (!o) break;
                o->ld_addr = la;
                o->ld_size = is.ld_sz[l] ? is.ld_sz[l] : 8;
                o->ld_idx = li >= 0 ? li : -1;
                o->val = lv;
                o->expr_kind = 1;
                snprintf(o->expr, sizeof(o->expr), "%s", ex);
                sbtok_add(&toks, ex, lv, (DWORD64)P->n);
            }
        }

        /* ---------------- binop instances ---------------------------------- */
        if (!strcmp(is.pattern, "BINOP") || !strncmp(is.pattern, "BINOP_", 6)) {
            DWORD64 va = 0, vb = 0, vr = 0;
            int alive = sb_binop_alive(&M, r, x, &va, &vb, &vr);
            int sym = -1;
            if (!strncmp(is.pattern, "BINOP_", 6)) {
                int hidx = -1;
                for (int q = 0; q < sem->count && q < 512; q++)
                    if (sem->handler_rva[q] == x->handler_rva) { hidx = q; break; }
                if (hidx >= 0) sym = bin_sym_of[hidx];
                if (sym >= 0 && alive && !(alive & (1 << sym))) sym = -1;
            }
            if (sym < 0 && alive) {
                int na = 0, pick = -1;
                for (int q = 0; q < 9; q++)
                    if (alive & (1 << q)) { na++; if (pick < 0) pick = q; }
                sym = (na == 1) ? pick : 0;
            }
            if (sym < 0) sym = 0;
            SbcOp *o = sbc_new(P, SB_BINOP, x, inst);
            if (o) {
                o->a = va; o->b = vb; o->val = vr; o->binop = sym;
                SbCell *pa = sbs_at(&stk, x->vsp_in - 8);
                SbCell *pb = sbs_at(&stk, x->vsp_in - 16);
                char ex[448];
                int ok = 0;
                if (pa && pb && pa->val == va && pb->val == vb) {
                    switch (sym) {
                    case 0: snprintf(ex, sizeof(ex), "(%s + %s)",
                                     pa->expr, pb->expr); ok = 1; break;
                    case 1: snprintf(ex, sizeof(ex), "(%s - %s)",
                                     pb->expr, pa->expr); ok = 1; break;
                    case 2: snprintf(ex, sizeof(ex), "(%s ^ %s)",
                                     pa->expr, pb->expr); ok = 1; break;
                    case 3: snprintf(ex, sizeof(ex), "(%s & %s)",
                                     pa->expr, pb->expr); ok = 1; break;
                    case 4: snprintf(ex, sizeof(ex), "(%s | %s)",
                                     pa->expr, pb->expr); ok = 1; break;
                    case 5: snprintf(ex, sizeof(ex), "(%s * %s)",
                                     pa->expr, pb->expr); ok = 1; break;
                    case 6: snprintf(ex, sizeof(ex), "rol(%s, %s)",
                                     pa->expr, pb->expr); ok = 1; break;
                    case 7: snprintf(ex, sizeof(ex), "(%s << (%s & 63))",
                                     pa->expr, pb->expr); ok = 1; break;
                    case 8: snprintf(ex, sizeof(ex), "(%s >> (%s & 63))",
                                     pa->expr, pb->expr); ok = 1; break;
                    }
                }
                if (!ok) {
                    snprintf(ex, sizeof(ex), "%s /* journal pin */",
                             sb_hexs(vr));
                    P->ops_degraded++;
                } else {
                    P->ops_bound++;
                }
                snprintf(o->expr, sizeof(o->expr), "%s", ex);
                /* pop2 push1 on the estack */
                SbCell d;
                if (pa && pa->addr == x->vsp_in - 8) sbs_pop(&stk, &d);
                if (sbs_at(&stk, x->vsp_in - 16)) sbs_pop(&stk, &d);
                sbs_write_cell(&stk, x->vsp_out - 8, vr, ex, ok);
            }
        }

        /* ---------------- qword CMP variant -------------------------------- */
        if (!strcmp(is.pattern, "VM_CMP")) {
            SbcOp *o = sbc_new(P, SB_CMP, x, inst);
            if (o) {
                sb_mem_get(&M, x->vsp_in - 8, &o->a);
                sb_mem_get(&M, x->vsp_in - 16, &o->b);
                o->val = (DWORD64)is.imm;
                char exa[224], exb[224];
                SbCell *ca = sbs_at(&stk, x->vsp_in - 8);
                SbCell *cb = sbs_at(&stk, x->vsp_in - 16);
                snprintf(exa, sizeof(exa), "%s",
                         (ca && ca->val == o->a) ? ca->expr : sb_hexs(o->a));
                snprintf(exb, sizeof(exb), "%s",
                         (cb && cb->val == o->b) ? cb->expr : sb_hexs(o->b));
                snprintf(o->expr_a, sizeof(o->expr_a), "%s", exa);
                snprintf(o->expr_b, sizeof(o->expr_b), "%s", exb);
                snprintf(o->expr, sizeof(o->expr), "cmp(%s, %s) -> %s",
                         exa, exb, sb_hexs((DWORD64)is.imm));
            }
        }

        /* ---------------- branch ------------------------------------------ */
        {
            int is_br = 0;
            DWORD64 cond_addr = 0;
            int cond_kind = 0;
            if (sb_branch_info(br, x->handler_rva, &is_br, &cond_addr,
                               &cond_kind) &&
                is_br) {
                int flag = -1;
                if (cond_kind == 2) {
                    flag = (int)(x->entry_eflags & 0xFF);
                } else if (cond_addr) {
                    for (DWORD64 w = x->write_idx_first;
                         w < x->write_idx_last && w < r->write_count; w++) {
                        VmTrWrite *tw = &r->writes[w];
                        if (tw->addr == cond_addr && !tw->partial)
                            flag = (int)(tw->value & 0xFF);
                    }
                }
                SbcOp *o = sbc_new(P, SB_BRANCH, x, inst);
                if (o) {
                    o->flag = flag;
                    o->cond_kind = cond_kind;
                    o->flag_side = sb_branch_side(br, x->handler_rva, flag);
                    o->ld_addr = cond_addr;
                    snprintf(o->expr, sizeof(o->expr),
                             "flag=0x%02X side=%d",
                             flag >= 0 ? (unsigned)flag : 0, o->flag_side);
                }
            }
        }

        /* ---------------- vsp adjust ---------------------------------------- */
        if (x->vsp_out != x->vsp_in) {
            sbs_set_top(&stk, x->vsp_out, &M);
            SbcOp *o = sbc_new(P, SB_ADD_VSP, x, inst);
            if (o) o->val = (DWORD64)(int64_t)(x->vsp_out - x->vsp_in);
        }

        /* ---------------- self-check ---------------------------------------- */
        {
            int bad = 0;
            for (int k = 0; k < stk.n && k < 6; k++) {
                DWORD64 a = stk.cells[k].addr;
                int was_touched = 0;
                for (int q = 0; q < touched_n; q++)
                    if (touched[q] == a) { was_touched = 1; break; }
                if (was_touched) continue;
                if (a < x->vsp_out) continue;
                DWORD64 jv = 0;
                if (sb_mem_get(&M, a, &jv) && jv != stk.cells[k].val) {
                    bad++;
                    snprintf(stk.cells[k].expr, sizeof(stk.cells[k].expr),
                             "%s /* repin */", sb_hexs(jv));
                    stk.cells[k].val = jv;
                    stk.cells[k].bound = 0;
                }
            }
            if (bad) P->ops_degraded += bad;
        }
    }

    if (seg_open) P->seg_n = seg + 1;
    if (P->n < 4) {
        snprintf(P->reason, sizeof(P->reason),
                 "decoded only %d ops from %d instances", P->n, P->inst_n);
        return 0;
    }
    return 1;
}

/* ============================================================================
 * structuring: periodic handler-instance runs -> for-loops
 * ==========================================================================*/

static int sb_period_match(SbcProg *P, int start, int period)
{
    for (int q = 0; q < period; q++)
        if (P->inst_rva[start + q] != P->inst_rva[start + period + q])
            return 0;
    return 1;
}

static DWORD64 sb_op_field(SbcOp *o, int field)
{
    if (!o) return 0;
    return field == 0 ? o->val : field == 1 ? o->ld_addr :
           field == 2 ? o->call_ret : o->call_target;
}

/* fit one field across the K periods of a run to constant-or-linear */
static int sb_fit_field(SbcProg *P, int base_inst, int period, int reps,
                        int op_off, int field, int allow_linear,
                        DWORD64 *v0, DWORD64 *dd)
{
    int a0 = P->inst_op_first[base_inst];
    int a1 = P->inst_op_first[base_inst + period];
    if (a0 + op_off >= a1) return 0;
    DWORD64 first = sb_op_field(&P->ops[a0 + op_off], field);
    DWORD64 last = 0;
    int li = base_inst + (reps - 1) * period;
    int b0 = P->inst_op_first[li];
    int b1 = P->inst_op_first[li + period];
    if (b0 + op_off >= b1) return 0;
    last = sb_op_field(&P->ops[b0 + op_off], field);
    if (first == last) {
        *v0 = first; *dd = 0;
        return 1;
    }
    if (!allow_linear || reps < 3) return 0;
    DWORD64 d = (last - first) / (DWORD64)(reps - 1);
    if (first + d * (DWORD64)(reps - 1) != last) return 0;
    for (int k = 1; k < reps - 1; k++) {
        int c0 = P->inst_op_first[base_inst + k * period];
        int c1 = P->inst_op_first[base_inst + k * period + period];
        if (c0 + op_off >= c1) return 0;
        if (sb_op_field(&P->ops[c0 + op_off], field) !=
            first + d * (DWORD64)k)
            return 0;
    }
    *v0 = first; *dd = d;
    return 1;
}

/* can this op offset be emitted once for all K periods? outputs the value
   progression for the op's dominant field */
static int sb_fit_op(SbcProg *P, int base_inst, int period, int reps,
                     int op_off, DWORD64 *v0, DWORD64 *dd)
{
    int a0 = P->inst_op_first[base_inst];
    int a1 = P->inst_op_first[base_inst + period];
    if (a0 + op_off >= a1) return 0;
    SbcOp *o0 = &P->ops[a0 + op_off];
    /* identical op shape across all periods */
    for (int k = 1; k < reps; k++) {
        int c0 = P->inst_op_first[base_inst + k * period];
        int c1 = P->inst_op_first[base_inst + k * period + period];
        if (c1 - c0 != a1 - a0) return 0;
        SbcOp *ok = &P->ops[c0 + op_off];
        if (ok->op != o0->op || ok->slot != o0->slot) return 0;
    }
    switch (o0->op) {
    case SB_NOP:
    case SB_CMP:
    case SB_BRANCH:
    case SB_VMEXIT:      /* excluded earlier anyway */
        return 0;
    case SB_BINOP:
        /* folded from the stack; only the pinned variant needs the fit of
           its result value, which the consuming op owns -> always fits */
        return 1;
    case SB_ADD_VSP:
        return sb_fit_field(P, base_inst, period, reps, op_off, 0, 0, v0, dd);
    case SB_VCALL: {
        DWORD64 t0 = 0, td = 0;
        if (!sb_fit_field(P, base_inst, period, reps, op_off, 3, 0, &t0, &td))
            return 0;                       /* target must be constant */
        return sb_fit_field(P, base_inst, period, reps, op_off, 2, 1, v0, dd);
    }
    case SB_LOAD: {
        DWORD64 a0v = 0, ad = 0;
        if (!sb_fit_field(P, base_inst, period, reps, op_off, 1, 1,
                          &a0v, &ad))
            return 0;
        return sb_fit_field(P, base_inst, period, reps, op_off, 0, 1,
                            v0, dd);
    }
    case SB_STORE: {
        DWORD64 a0v = 0, ad = 0;
        if (!sb_fit_field(P, base_inst, period, reps, op_off, 1, 1,
                          &a0v, &ad))
            return 0;
        return sb_fit_field(P, base_inst, period, reps, op_off, 0, 1,
                            v0, dd);
    }
    default:            /* PUSH / SET / POP */
        return sb_fit_field(P, base_inst, period, reps, op_off, 0, 1, v0, dd);
    }
}

static void sbc_structure(SbcProg *P, VmHandlerStats *h)
{
    int n = P->inst_n;
    int i = 0;
    while (i + 2 <= n && P->runs_n < SBC_MAX_RUNS) {
        int best_p = 0, best_len = 0, best_k = 0;
        int pmax = (n - i) / 2;
        if (pmax > 64) pmax = 64;
        for (int p = 1; p <= pmax; p++) {
            if (!sb_period_match(P, i, p)) continue;
            int K = 2;
            while (i + (K + 1) * p <= n &&
                   sb_period_match(P, i + (K - 1) * p, p))
                K++;
            if (K * p > best_len) { best_len = K * p; best_p = p; best_k = K; }
        }
        if (best_p > 0 && best_k >= 2) {
            P->runs[P->runs_n].start = i;
            P->runs[P->runs_n].period = best_p;
            P->runs[P->runs_n].reps = best_k;
            P->runs[P->runs_n].structured = 0;
            P->runs_n++;
            i += best_len;
        } else {
            i++;
        }
    }
    for (int R = 0; R < P->runs_n; R++) {
        int st = P->runs[R].start, p = P->runs[R].period, K = P->runs[R].reps;
        if (st + K * p > n) { P->runs[R].structured = 0; continue; }
        VmHandlerExec *x0 = &h->exec[st];
        VmHandlerExec *x1 = &h->exec[st + p - 1];
        if (x0->vsp_in != x1->vsp_out) continue;   /* estack net-zero/period */
        int a0 = P->inst_op_first[st];
        int a1 = P->inst_op_first[st + p];
        int ok = (a1 > a0);
        for (int oi = a0; oi < a1 && ok; oi++) {
            SbcOp *o = &P->ops[oi];
            if (o->op == SB_VMEXIT) { ok = 0; break; }
            if (o->op == SB_NOP || o->op == SB_CMP || o->op == SB_BRANCH)
                continue;
            DWORD64 v0 = 0, dd = 0;
            if (!sb_fit_op(P, st, p, K, oi - a0, &v0, &dd)) ok = 0;
        }
        P->runs[R].structured = ok;
    }
}

/* ============================================================================
 * structural branch recovery: concolic-fork merge
 *
 * The recorded linear chain contains only one side of every branch. The
 * concolic pass (P1.5) already proved, per multi-successor handler, which
 * observable byte slot / eflags steers the successor, and recorded one fork
 * trace per observed value with that byte patched. Here every fork trace is
 * aligned against the linear chain (common rva prefix = up to the flipped
 * branch's successor; common rva suffix = reconvergence), decoded with the
 * same VM-stack model, and spliced into the linear op chain as a real
 * if/else (else-if for >2 recorded sides, goto-form when the regions are too
 * deep to nest): both sides of the branch end up in the pseudocode, and the
 * step validation runs over BOTH sides (the linear harness plus one harness
 * function per fork chain).
 *
 * The branch condition itself is recovered honestly two ways:
 *   - proven: the cmp operands are in the op stream; a predicate
 *     (<, <=, >, >=, ==, != over u64/s64) is fitted over ALL recorded cmp
 *     samples of that condition slot and must be consistent across every
 *     sample (typically 20-90) with exactly one value mapping - then the if
 *     condition is the operand-level comparison;
 *   - pinned: no single predicate fits - the condition becomes an equality
 *     against a recorded flag pin (vmflg_k(), same contract as vmcall/vm_ld
 *     pins), labelled as such.
 * ==========================================================================*/

/* ---- operand predicates --------------------------------------------------- */

enum {
    SBP_U_LT, SBP_U_LE, SBP_U_GT, SBP_U_GE, SBP_EQ, SBP_NE,
    SBP_S_LT, SBP_S_LE, SBP_S_GT, SBP_S_GE, SBP_COUNT
};
static const char *sbp_cop[SBP_COUNT] = {
    "<", "<=", ">", ">=", "==", "!=", "<", "<=", ">", ">="
};
static const int sbp_neg[SBP_COUNT] = {
    SBP_U_GE, SBP_U_GT, SBP_U_LE, SBP_U_LT, SBP_NE, SBP_EQ,
    SBP_S_GE, SBP_S_GT, SBP_S_LE, SBP_S_LT
};
static int sbp_eval(int p, DWORD64 a, DWORD64 b)
{
    int64_t sa = (int64_t)a, sb2 = (int64_t)b;
    switch (p) {
    case SBP_U_LT: return a <  b;   case SBP_U_LE: return a <= b;
    case SBP_U_GT: return a >  b;   case SBP_U_GE: return a >= b;
    case SBP_EQ:   return a == b;   case SBP_NE:  return a != b;
    case SBP_S_LT: return sa <  sb2; case SBP_S_LE: return sa <= sb2;
    case SBP_S_GT: return sa >  sb2; case SBP_S_GE: return sa >= sb2;
    }
    return 0;
}

#define SBC_MAX_CONDS 64
#define SBC_COND_SAMPLES 256
typedef struct {
    int      used;
    int      kind;           /* 0 = byte slot, 2 = entry eflags */
    DWORD64  cond_addr;      /* kind 0 */
    DWORD64  branch_rva;     /* kind 2 */
    int      pred;           /* SBP_* when proven, -1 = pinned */
    DWORD64  v_true, v_false;/* predicate-true / -false observed value */
    int      samples;
    DWORD64  sa[SBC_COND_SAMPLES];   /* cmp left operand per sample */
    DWORD64  sb[SBC_COND_SAMPLES];   /* cmp right operand per sample */
    DWORD64  sv[SBC_COND_SAMPLES];   /* observed condition value */
} SbCond;

/* find (or create) the cond slot for a key */
static SbCond *sb_cond_get(SbCond *cs, int *n, int kind, DWORD64 addr,
                           DWORD64 rva)
{
    for (int i = 0; i < *n; i++)
        if (cs[i].kind == kind &&
            ((kind == 0 && cs[i].cond_addr == addr) ||
             (kind == 2 && cs[i].branch_rva == rva)))
            return &cs[i];
    if (*n >= SBC_MAX_CONDS) return NULL;
    SbCond *c = &cs[(*n)++];
    memset(c, 0, sizeof(*c));
    c->kind = kind;
    c->cond_addr = addr;
    c->branch_rva = rva;
    c->pred = -1;
    return c;
}

static void sb_cond_sample(SbCond *c, DWORD64 a, DWORD64 b, DWORD64 val)
{
    if (c->samples >= 256) return;
    c->sa[c->samples] = a;
    c->sb[c->samples] = b;
    c->sv[c->samples] = val;
    c->samples++;
}

/* fit a unique predicate over the collected samples; needs >=4 samples and
   exactly two distinct observed values */
static void sb_cond_fit(SbCond *c)
{
    if (c->samples < 4) return;
    DWORD64 v0 = 0, v1 = 0;
    int distinct = 0;
    for (int i = 0; i < c->samples; i++) {
        int seen = 0;
        for (int k = 0; k < distinct; k++) {
            DWORD64 *vk = k == 0 ? &v0 : &v1;
            if (*vk == c->sv[i]) { seen = 1; break; }
        }
        if (!seen) {
            if (distinct == 0) v0 = c->sv[i];
            else if (distinct == 1) v1 = c->sv[i];
            else return;              /* 3+ values: never a binary predicate */
            distinct++;
        }
    }
    if (distinct != 2) return;
    /* unique (predicate, orientation) consistent across all samples */
    int found_pred = -1, found_neg = 0, found_n = 0;
    for (int p = 0; p < SBP_COUNT; p++) {
        for (int neg = 0; neg < 2; neg++) {
            DWORD64 vt = neg ? v1 : v0, vf = neg ? v0 : v1;
            int ok = 1;
            for (int i = 0; i < c->samples; i++) {
                DWORD64 want = sbp_eval(p, c->sa[i], c->sb[i]) ? vt : vf;
                if (want != c->sv[i]) { ok = 0; break; }
            }
            if (ok) { found_pred = p; found_neg = neg; found_n++; }
        }
    }
    if (found_n == 1 && found_pred >= 0) {
        c->pred = found_pred;
        c->v_true = found_neg ? v1 : v0;
        c->v_false = found_neg ? v0 : v1;
    }
}

/* collect + fit all condition proofs from the decoded op stream */
static void sb_build_conds(SbcProg *P, SbCond *cs, int *cs_n)
{
    /* kind 0: every cmp byte-store groups by slot address */
    for (int i = 0; i < P->n; i++) {
        SbcOp *o = &P->ops[i];
        if (o->op != SB_CMP || !o->ld_addr) continue;
        SbCond *c = sb_cond_get(cs, cs_n, 0, o->ld_addr, 0);
        if (!c) continue;
        sb_cond_sample(c, o->a, o->b, o->val & 0xFF);
    }
    /* kind 2: pair each eflags-steered branch with the nearest preceding cmp */
    for (int i = 0; i < P->n; i++) {
        SbcOp *o = &P->ops[i];
        if (o->op != SB_BRANCH || o->cond_kind != 2 || o->flag < 0) continue;
        int j = -1;
        for (int k = i - 1; k >= 0 && k >= i - 64; k--) {
            if (P->ops[k].op == SB_CMP) { j = k; break; }
            if (P->ops[k].op == SB_BRANCH) break;   /* another branch first */
        }
        if (j < 0) continue;
        SbCond *c = sb_cond_get(cs, cs_n, 2, 0, o->handler_rva);
        if (!c) continue;
        sb_cond_sample(c, P->ops[j].a, P->ops[j].b, (DWORD64)o->flag);
    }
    for (int i = 0; i < *cs_n; i++) sb_cond_fit(&cs[i]);
}

/* ---- the merged fork table ------------------------------------------------- */

#define SBC_MAX_FORKS  32
#define SBC_MAX_SEEDS  8192
typedef struct {
    int      used;            /* merged into the linear listing */
    int      idx;             /* fork table index (0..): _vmf/vmflg names */
    int      fork_seq;        /* original fork trace number (paths order) */
    int      br_inst;         /* branch instance in the LINEAR chain */
    int      taken_lo, taken_hi;   /* linear instance range of the taken side */
    int      else_hi;         /* fork instances end exclusive (start=br_inst+1) */
    int      clipped;         /* else side truncated at the fork's VM exit */
    int      flip_mode;       /* 0 = byte-slot patch, 1 = machine-jcc flip */
    int      cond_kind;
    DWORD64  cond_addr;
    DWORD64  v_taken;         /* recorded condition value on the linear side */
    DWORD64  v_else;          /* value the concolic pass patched in */
    int      proof;           /* SbCond index, -1 = pinned flag equality */
    int      pred_neg;        /* predicate must be negated for the taken side */
    int      else_seg;        /* fork chain segment holding the else region */
    char     cmp_expr_a[200]; /* bound cmp operands (proven conditions) */
    char     cmp_expr_b[200];
    char     note[128];
    /* compact fork program: full chain decode, pins renumbered to master */
    SbcOp   *ops;  int ops_n;
    int      inst_n;
    int     *inst_op_first;       /* [inst_n + 1] */
    unsigned char *slot_seen;     /* bitset: (seg * SBC_MAX_SLOTS + slot) */
    struct { int seg, slot; DWORD64 val; int have; } *seeds;
    int      seeds_n;
    struct { int slot; DWORD64 val; } *assigns;
    int      assigns_n;
    int      seg_n;
} SbFork;

static void sb_fork_free(SbFork *fk)
{
    free(fk->ops);
    free(fk->inst_op_first);
    free(fk->slot_seen);
    free(fk->seeds);
    free(fk->assigns);
    memset(fk, 0, sizeof(*fk));
}

/* is `inst` covered by one of the structured periodic runs? */
static int sb_in_run(SbcProg *P, int inst)
{
    for (int R = 0; R < P->runs_n; R++) {
        if (!P->runs[R].structured) continue;
        int st = P->runs[R].start;
        int en = st + P->runs[R].reps * P->runs[R].period;
        if (inst >= st && inst < en) return 1;
    }
    return 0;
}

/* text renumbering: rewrite every "<tok><digits>(" to "<tok><map[digits]>(" */
static void sb_renum_expr(char *expr, size_t cap, const char *tok,
                          const int *map, int map_cap)
{
    if (!expr || !expr[0]) return;
    size_t tl = strlen(tok);
    size_t i = 0, w = 0;
    char out[512];
    while (expr[i] && w + 24 < sizeof(out)) {
        if (!strncmp(expr + i, tok, tl)) {
            char *end = NULL;
            long v = strtol(expr + i + tl, &end, 10);
            if (end && end > expr + i + tl && *end == '(' &&
                v >= 0 && v < map_cap) {
                w += (size_t)snprintf(out + w, sizeof(out) - w,
                                      "%s%d", tok, map[v]);
                i = (size_t)(end - expr);
                continue;
            }
        }
        out[w++] = expr[i++];
    }
    out[w] = 0;
    snprintf(expr, cap, "%s", out);
}

/* merge the fork program's call/load pins into the master tables (shared
   entries reused by value) and renumber the fork op exprs */
static int sb_pin_merge(SbcProg *P, SbcProg *Pf)
{
    int *cmap = (int *)malloc(sizeof(int) * (size_t)(Pf->calls_n + 1));
    int *lmap = (int *)malloc(sizeof(int) * (size_t)(Pf->lds_n + 1));
    if (!cmap || !lmap) { free(cmap); free(lmap); return 0; }
    for (int i = 0; i < Pf->calls_n; i++) {
        int found = -1;
        for (int j = 0; j < P->calls_n; j++)
            if (P->calls[j].target == Pf->calls[i].target &&
                P->calls[j].ret == Pf->calls[i].ret) { found = j; break; }
        if (found < 0 && P->calls_n < SBC_MAX_CALLS) {
            found = P->calls_n++;
            P->calls[found] = Pf->calls[i];
        }
        cmap[i] = found >= 0 ? found : 0;
    }
    for (int i = 0; i < Pf->lds_n; i++) {
        int found = -1;
        for (int j = 0; j < P->lds_n; j++)
            if (P->lds[j].addr == Pf->lds[i].addr &&
                P->lds[j].val == Pf->lds[i].val) { found = j; break; }
        if (found < 0 && P->lds_n < SBC_MAX_LOADS) {
            found = P->lds_n++;
            P->lds[found] = Pf->lds[i];
        }
        lmap[i] = found >= 0 ? found : 0;
    }
    for (int i = 0; i < Pf->n; i++) {
        SbcOp *o = &Pf->ops[i];
        sb_renum_expr(o->expr, sizeof(o->expr), "vmcall_", cmap, Pf->calls_n);
        sb_renum_expr(o->expr, sizeof(o->expr), "vm_ld_", lmap, Pf->lds_n);
        sb_renum_expr(o->expr_a, sizeof(o->expr_a), "vmcall_", cmap, Pf->calls_n);
        sb_renum_expr(o->expr_a, sizeof(o->expr_a), "vm_ld_", lmap, Pf->lds_n);
        sb_renum_expr(o->expr_b, sizeof(o->expr_b), "vmcall_", cmap, Pf->calls_n);
        sb_renum_expr(o->expr_b, sizeof(o->expr_b), "vm_ld_", lmap, Pf->lds_n);
    }
    free(cmap);
    free(lmap);
    return 1;
}

/* load + align + decode one fork trace into a compact SbFork entry */
static int sb_fork_load(SbcProg *P, VmModel *m, VmSemanticsSet *sem,
                        VmBranchInventory *br, const char *path,
                        const VmForkInfo *info, const char *pe_path,
                        SbFork *fk, SbCond *conds, int conds_n,
                        int *runs_hit)
{
    memset(fk, 0, sizeof(*fk));
    fk->proof = -1;
    if (!info || !info->branch_rva) {
        snprintf(fk->note, sizeof(fk->note), "not an inventory fork");
        return 0;
    }
    VmRecorder *fr = vmtr_load(path);
    if (!fr) {
        snprintf(fk->note, sizeof(fk->note), "trace load failed");
        return 0;
    }
    static VmHandlerStats fh;          /* reused per fork */
    if (fh.exec) free(fh.exec);
    memset(&fh, 0, sizeof(fh));
    if (!vmh_extract(fr, m, &fh)) {
        snprintf(fk->note, sizeof(fk->note), "no handler chain");
        vmtr_free(fr);
        return 0;
    }

    /* 1. align: common prefix = up to the flipped branch's successor */
    int L = P->inst_n, F = (int)fh.count;
    int pre = 0;
    while (pre < L && pre < F &&
           P->inst_rva[pre] == fh.exec[pre].handler_rva)
        pre++;
    if (pre <= 0 || pre >= F) {
        snprintf(fk->note, sizeof(fk->note),
                 "fork did not diverge (pre=%d F=%d)", pre, F);
        vmtr_free(fr);
        if (fh.exec) { free(fh.exec); fh.exec = NULL; }
        return 0;
    }
    /* the flipped branch must land inside the handler region: a fork that
       jumps to a non-handler address is a corrupted flip (the patched byte
       decrypted to garbage), not a real recorded side. The handler region
       is derived from the chain's own dispatch targets (the poly model has
       no handler table; first/last_dispatch_addr are dispatcher code
       addresses, not handler bounds) */
    {
        DWORD64 h_lo = ~0ULL, h_hi = 0;
        for (int q = 0; q < L; q++) {
            if (P->inst_rva[q] < h_lo) h_lo = P->inst_rva[q];
            if (P->inst_rva[q] > h_hi) h_hi = P->inst_rva[q];
        }
        h_lo &= ~0xFFFFULL;
        h_hi = (h_hi + 0xFFFFULL) & ~0xFFFFULL;
        if (fh.exec[pre].handler_rva < h_lo ||
            fh.exec[pre].handler_rva > h_hi) {
            snprintf(fk->note, sizeof(fk->note),
                     "fork diverged to a non-handler address 0x%llX "
                     "(corrupted flip, pre=%d)",
                     (unsigned long long)fh.exec[pre].handler_rva, pre);
            vmtr_free(fr);
            if (fh.exec) { free(fh.exec); fh.exec = NULL; }
            return 0;
        }
    }
    int post = 0;
    while (post < L - pre && post < F - pre &&
           P->inst_rva[L - 1 - post] == fh.exec[F - 1 - post].handler_rva)
        post++;

    /* 2. the branch instance: the last instance of the flipped branch
       handler in the common prefix (the divergence is its next dispatch) */
    int br_inst = -1;
    for (int j = pre - 1; j >= 0; j--) {
        if (P->inst_rva[j] != info->branch_rva) continue;
        int brop = -1;
        for (int q = P->inst_op_first[j];
             q < (j + 1 < P->inst_n ? P->inst_op_first[j + 1] : P->n); q++)
            if (P->ops[q].op == SB_BRANCH) { brop = q; break; }
        if (brop < 0) continue;
        SbcOp *bo = &P->ops[brop];
        /* byte-cond branches match by slot; eflags branches (cond 0) match
           by kind; jcc-flip forks carry the inventory cond the same way */
        if (info->cond_addr) {
            if (bo->ld_addr != info->cond_addr) continue;
        } else {
            if (bo->cond_kind != 2) continue;
        }
        br_inst = j;
        break;
    }
    if (br_inst < 0) {
        snprintf(fk->note, sizeof(fk->note),
                 "branch instance not found in the common prefix (pre=%d)",
                 pre);
        vmtr_free(fr);
        if (fh.exec) { free(fh.exec); fh.exec = NULL; }
        return 0;
    }
    if (sb_in_run(P, br_inst)) {
        /* taken region spans loop iterations: unrolled loops stay honest */
        snprintf(fk->note, sizeof(fk->note),
                 "branch sits inside a periodic run (kept unrolled, br=%d)",
                 br_inst);
        (*runs_hit)++;
        vmtr_free(fr);
        if (fh.exec) { free(fh.exec); fh.exec = NULL; }
        return 0;
    }
    fk->br_inst = br_inst;
    fk->taken_lo = br_inst + 1;
    fk->taken_hi = L - post;
    fk->else_hi = F - post;
    fk->cond_kind = 0;
    fk->cond_addr = info->cond_addr;
    fk->v_else = info->wp_invert_to & 0xFF;
    fk->flip_mode = info->flip_mode;
    if (fk->taken_lo >= fk->taken_hi && fk->taken_lo >= fk->else_hi) {
        snprintf(fk->note, sizeof(fk->note), "empty regions");
        vmtr_free(fr);
        if (fh.exec) { free(fh.exec); fh.exec = NULL; }
        return 0;
    }

    /* 3. decode the fork chain with the same VM-stack model */
    static SbcProg Pf;                  /* ~10 MB, reused per fork */
    VmsReplay *rpf = vms_replay_open(fr, pe_path);
    if (!rpf) {
        snprintf(fk->note, sizeof(fk->note), "fork replay open failed");
        vmtr_free(fr);
        if (fh.exec) { free(fh.exec); fh.exec = NULL; }
        return 0;
    }
    if (!sbc_decode(fr, rpf, m, &fh, sem, NULL, &Pf)) {
        snprintf(fk->note, sizeof(fk->note), "fork decode: %s", Pf.reason);
        vms_replay_close(rpf);
        vmtr_free(fr);
        if (fh.exec) { free(fh.exec); fh.exec = NULL; }
        return 0;
    }
    vms_replay_close(rpf);
    if (!sb_pin_merge(P, &Pf)) {
        snprintf(fk->note, sizeof(fk->note), "pin merge failed");
        vmtr_free(fr);
        if (fh.exec) { free(fh.exec); fh.exec = NULL; }
        return 0;
    }

    /* 4. compact copy (the static Pf is reused by the next fork) */
    fk->ops_n = Pf.n;
    fk->ops = (SbcOp *)malloc(sizeof(SbcOp) * (size_t)(Pf.n + 1));
    fk->inst_op_first = (int *)malloc(sizeof(int) *
                                      (size_t)(Pf.inst_n + 2));
    fk->slot_seen = (unsigned char *)calloc(1,
        (size_t)((SBC_MAX_SEGS * SBC_MAX_SLOTS + 7) / 8));
    fk->seeds = malloc(sizeof(*fk->seeds) * SBC_MAX_SEEDS);
    fk->assigns = malloc(sizeof(*fk->assigns) *
                         (size_t)(Pf.assigns_n + 1));
    if (!fk->ops || !fk->inst_op_first || !fk->slot_seen ||
        !fk->seeds || !fk->assigns) {
        sb_fork_free(fk);
        vmtr_free(fr);
        if (fh.exec) { free(fh.exec); fh.exec = NULL; }
        return 0;
    }
    memcpy(fk->ops, Pf.ops, sizeof(SbcOp) * (size_t)Pf.n);
    fk->inst_n = Pf.inst_n;
    for (int i = 0; i <= Pf.inst_n; i++)
        fk->inst_op_first[i] = i < Pf.inst_n ? Pf.inst_op_first[i] : Pf.n;
    fk->seg_n = Pf.seg_n;
    for (int sg = 0; sg < Pf.seg_n && sg < SBC_MAX_SEGS; sg++)
        for (int s = 0; s < SBC_MAX_SLOTS; s++) {
            if (!Pf.seg_slot_seen[sg][s]) continue;
            DWORD64 bit = (DWORD64)(sg * SBC_MAX_SLOTS + s);
            fk->slot_seen[bit >> 3] |= (unsigned char)(1u << (bit & 7));
            if (fk->seeds_n < SBC_MAX_SEEDS) {
                fk->seeds[fk->seeds_n].seg = sg;
                fk->seeds[fk->seeds_n].slot = s;
                fk->seeds[fk->seeds_n].val = Pf.seg_seed[sg][s];
                fk->seeds[fk->seeds_n].have = Pf.seg_seedhave[sg][s];
                fk->seeds_n++;
            }
        }
    fk->assigns_n = Pf.assigns_n;
    for (int i = 0; i < Pf.assigns_n; i++) {
        fk->assigns[i].slot = Pf.assigns[i].slot;
        fk->assigns[i].val = Pf.assigns[i].val;
    }
    vmtr_free(fr);
    if (fh.exec) { free(fh.exec); fh.exec = NULL; }

    /* 5. clip the else side at the fork's own VM exit */
    {
        int hi = fk->else_hi;
        for (int t = fk->br_inst + 1; t < hi && t < fk->inst_n; t++) {
            int o0 = fk->inst_op_first[t],
                o1 = fk->inst_op_first[t + 1];
            int hit_exit = 0;
            for (int q = o0; q < o1; q++)
                if (fk->ops[q].op == SB_VMEXIT) { hit_exit = 1; break; }
            if (hit_exit) {
                if (t + 1 < hi) {
                    fk->else_hi = t + 1;
                    fk->clipped = 1;
                }
                break;
            }
        }
        /* which fork-chain segment holds the else region (for the merged
           listing's slot declarations) */
        int o0e = fk->inst_op_first[fk->br_inst + 1 <= fk->inst_n
                                    ? fk->br_inst + 1 : fk->inst_n];
        fk->else_seg = 0;
        for (int q = 0; q < o0e; q++)
            if (fk->ops[q].op == SB_VMEXIT) fk->else_seg++;
        if (fk->else_seg >= SBC_MAX_SEGS) fk->else_seg = SBC_MAX_SEGS - 1;
    }

    /* 6. condition: bound cmp op + proof */
    int cmp_op = -1;
    for (int q = P->inst_op_first[br_inst] - 1; q >= 0 &&
                    q >= P->inst_op_first[br_inst] - 96; q--) {
        if (P->ops[q].op == SB_CMP && P->ops[q].ld_addr == info->cond_addr) {
            cmp_op = q;
            break;
        }
    }
    fk->v_taken = 0;
    {
        int bflag = -1;
        for (int q = P->inst_op_first[br_inst];
             q < (br_inst + 1 < P->inst_n ? P->inst_op_first[br_inst + 1]
                                          : P->n); q++)
            if (P->ops[q].op == SB_BRANCH) { bflag = P->ops[q].flag; break; }
        if (bflag < 0 && cmp_op >= 0)
            bflag = (int)(P->ops[cmp_op].val & 0xFF);   /* the cmp's recorded byte */
        if (bflag < 0) bflag = 0;
        fk->v_taken = (DWORD64)bflag & 0xFF;
    }
    if (cmp_op >= 0) {
        int cmp_inst = P->ops[cmp_op].inst;
        if (!sb_in_run(P, cmp_inst)) {
            snprintf(fk->cmp_expr_a, sizeof(fk->cmp_expr_a), "%s",
                     P->ops[cmp_op].expr_a);
            snprintf(fk->cmp_expr_b, sizeof(fk->cmp_expr_b), "%s",
                     P->ops[cmp_op].expr_b);
        } else {
            cmp_op = -1;   /* operand exprs would carry loop counters */
        }
    }
    fk->proof = -1;
    if (cmp_op >= 0)
        for (int i = 0; i < conds_n; i++)
            if (conds[i].kind == 0 && conds[i].cond_addr == info->cond_addr &&
                conds[i].pred >= 0 && conds[i].samples >= 4) {
                fk->proof = i;
                fk->pred_neg = (fk->v_taken != conds[i].v_true);
                break;
            }
    /* pinned conditions read the recorded flag through a vmflg pin; the
       assignment is emitted right before the if, so nothing to mark here */
    fk->used = 1;
    return 1;
}

/* ============================================================================
 * emission + validation
 * ==========================================================================*/

/* strip comment markers so an expr is safe inside a block comment */
static void sb_cmt(const char *in, char *out, size_t n)
{
    size_t w = 0;
    for (size_t i = 0; in[i] && w + 1 < n; i++) {
        if (in[i] == '/' && in[i + 1] == '*') { out[w++] = '['; i++; continue; }
        if (in[i] == '*' && in[i + 1] == '/') { out[w++] = ']'; i++; continue; }
        out[w++] = in[i] == '\n' ? ' ' : in[i];
    }
    out[w] = 0;
}

static void em_pad(char *dst, size_t cap, int ind)
{
    int n = ind * 4;
    if (n > (int)cap - 1) n = (int)cap - 1;
    if (n < 0) n = 0;
    for (int i = 0; i < n; i++) dst[i] = ' ';
    dst[n] = 0;
}

/* emit one op at `ind` nesting levels; ret_id names the enclosing VM entry
   for the exit trace (fork-region exits reuse the listing's entry id) */
static void em_op_ind(FILE *f, SbcOp *o, int ind, int ret_id)
{
    char cm[448];
    char pad[64];
    em_pad(pad, sizeof(pad), ind);
    switch (o->op) {
    case SB_POP_REG:
    case SB_SET_REG:
        fprintf(f, "%sv%d = (%s); VTRACE(\"v%d\", v%d);%s\n",
                pad, o->slot, o->expr, o->slot, o->slot,
                (o->op == SB_SET_REG && o->binop)
                    ? "  /* sync: slot rewritten by native code */" : "");
        break;
    case SB_STORE:
        sb_cmt(o->expr, cm, sizeof(cm));
        fprintf(f, "%s/* store %s (pinned; not validated) */\n", pad, cm);
        break;
    case SB_VCALL:
        fprintf(f, "%s/* native call @RVA 0x%llX, ret 0x%llX -> %s */\n",
                pad,
                (unsigned long long)o->call_rva,
                (unsigned long long)o->call_ret,
                o->expr_kind ? "consumed by a later op" : "unconsumed here");
        break;
    case SB_BRANCH:
        sb_cmt(o->expr, cm, sizeof(cm));
        fprintf(f, "%s/* branch @RVA 0x%llX: %s */\n",
                pad, (unsigned long long)o->handler_rva, cm);
        break;
    case SB_CMP:
        sb_cmt(o->expr, cm, sizeof(cm));
        fprintf(f, "%s/* %s */\n", pad, cm);
        break;
    case SB_VMEXIT:
        fprintf(f, "%sVTRACE(\"ret%d\", (%s));\n",
                pad, ret_id >= 0 ? ret_id : o->seg, o->expr);
        fprintf(f, "%sreturn (%s);\n", pad, o->expr);
        break;
    default:
        break;
    }
}

/* condition expression for a merged branch side; returns 1 when the
   condition is an operand-level proven predicate, 0 when pinned */
static int sb_cond_text(SbFork *fk, SbCond *conds, char *out, size_t out_sz)
{
    if (fk->proof >= 0 && fk->cmp_expr_a[0] && fk->cmp_expr_b[0]) {
        SbCond *c = &conds[fk->proof];
        int pred = fk->pred_neg ? sbp_neg[c->pred] : c->pred;
        snprintf(out, out_sz, "(%s %s %s)",
                 fk->cmp_expr_a, sbp_cop[pred], fk->cmp_expr_b);
        return 1;
    }
    snprintf(out, out_sz, "(_vmf%d == 0x%02llXULL)", fk->idx,
             (unsigned long long)fk->v_taken);
    return 0;
}

/* emit the ops of instances [lo,hi) of one chain as a straight-line block;
   returns 1 when a VM exit ended the region early. Fork merges nested inside
   a region (up to depth 2) emit their own structural if/else - this is what
   turns a branch inside another branch's taken side into real structure. */
static int sb_emit_region(FILE *f, SbcOp *ops, const int *inst_op_first,
                          int lo, int hi, int ind, int ret_id,
                          SbFork *fks, int fks_n, SbCond *conds,
                          int depth, int seg_hi_inst, int *sites_out)
{
    for (int t = lo; t < hi; t++) {
        /* nested fork merge inside this region? */
        if (fks && fks_n && depth < 2) {
            int nf_here = 0;
            int fk_here[SBC_MAX_FORKS];
            for (int k = 0; k < fks_n && nf_here < SBC_MAX_FORKS; k++)
                if (fks[k].used && fks[k].br_inst == t)
                    fk_here[nf_here++] = k;
            if (nf_here > 0) {
                /* emit this instance's own ops first (its cmp / sync assigns /
                   branch annotation) - the structural if/else starts at the
                   NEXT instance, the divergent successor */
                int o0s = inst_op_first[t], o1s = inst_op_first[t + 1];
                for (int q = o0s; q < o1s; q++) {
                    em_op_ind(f, &ops[q], ind, ret_id);
                    if (ops[q].op == SB_VMEXIT)
                        return 1;
                }
                int fk_chain[SBC_MAX_FORKS], nfc = 0;
                for (int a = 1; a < nf_here; a++)
                    for (int b = a; b > 0 &&
                            fks[fk_here[b - 1]].flip_mode >
                                fks[fk_here[b]].flip_mode; b--) {
                        int tmp = fk_here[b];
                        fk_here[b] = fk_here[b - 1];
                        fk_here[b - 1] = tmp;
                    }
                for (int k = 0; k < nf_here; k++) {
                    int byte_fk = (fks[fk_here[k]].flip_mode == 0);
                    int jcc_last = (k == nf_here - 1);
                    if (byte_fk || jcc_last) fk_chain[nfc++] = fk_here[k];
                }
                SbFork *f0 = &fks[fk_chain[0]];
                int taken_hi = f0->taken_hi;
                for (int k = 1; k < nfc; k++)
                    if (fks[fk_chain[k]].taken_hi < taken_hi)
                        taken_hi = fks[fk_chain[k]].taken_hi;
                if (taken_hi < t + 1) taken_hi = t + 1;
                if (seg_hi_inst >= 0 && taken_hi > seg_hi_inst + 1)
                    taken_hi = seg_hi_inst + 1;
                if (taken_hi > hi) taken_hi = hi;
                if (sites_out) (*sites_out)++;
                char pad[64];
                em_pad(pad, sizeof(pad), ind);
                fprintf(f, "%s/* branch (instance %d): structural - both sides "
                        "recorded (nested; %d fork side(s)) */\n",
                        pad, t, nfc);
                for (int k = 0; k < nfc; k++) {
                    SbFork *fk = &fks[fk_chain[k]];
                    if (fk->proof < 0)
                        fprintf(f, "%su64 _vmf%d = vmflg_%d();  /* recorded "
                                "condition flag (pinned) */\n",
                                pad, fk->idx, fk->idx);
                }
                char cond[512];
                sb_cond_text(f0, conds, cond, sizeof(cond));
                fprintf(f, "%sif (%s) {\n", pad, cond);
                sb_emit_region(f, ops, inst_op_first, t + 1, taken_hi,
                               ind + 1, ret_id, fks, fks_n, conds,
                               depth + 1, seg_hi_inst, sites_out);
                for (int k = 0; k < nfc - 1; k++) {
                    SbFork *fk = &fks[fk_chain[k]];
                    fprintf(f, "%s} else if (_vmf%d == 0x%02llXULL) {\n",
                            pad, fk->idx, (unsigned long long)fk->v_else);
                    sb_emit_region(f, fk->ops, fk->inst_op_first,
                                   fk->br_inst + 1, fk->else_hi,
                                   ind + 1, ret_id,
                                   NULL, 0, NULL, depth + 1, -1, NULL);
                }
                {
                    SbFork *fk = &fks[fk_chain[nfc - 1]];
                    fprintf(f, "%s} else {  /* %s flipped side */\n", pad,
                            fk->flip_mode ? "machine-jcc" : "byte");
                    sb_emit_region(f, fk->ops, fk->inst_op_first,
                                   fk->br_inst + 1, fk->else_hi,
                                   ind + 1, ret_id,
                                   NULL, 0, NULL, depth + 1, -1, NULL);
                    fprintf(f, "%s}\n", pad);
                }
                t = taken_hi - 1;
                continue;
            }
        }
        int o0 = inst_op_first[t],
            o1 = inst_op_first[t + 1];
        for (int q = o0; q < o1; q++) {
            em_op_ind(f, &ops[q], ind, ret_id);
            if (ops[q].op == SB_VMEXIT)
                return 1;
        }
    }
    return 0;
}

/* emit one VM-entry function (one segment of the chain); handles the
   structured runs, the fork-merged structural branches and the plain ops */
static int sb_emit_segment(FILE *f, SbcProg *P,
                           const int *seg_first_op, const int *seg_last_op,
                           const int *seg_hi_inst, int sg, const char *fn_name,
                           SbFork *fks, int fks_n, SbCond *conds,
                           int *sites_out)
{
    int a0 = seg_first_op[sg], a1 = seg_last_op[sg];
    if (a0 > a1 || a0 >= P->n) return 0;
    int lo_inst = P->ops[a0].inst;
    int hi_inst = seg_hi_inst[sg];

    fprintf(f, "\nstatic u64 %s(void) {\n", fn_name);
    unsigned char decl_done[SBC_MAX_SLOTS];
    memset(decl_done, 0, sizeof(decl_done));
    for (int s = 0; s < SBC_MAX_SLOTS; s++)
        if (P->seg_slot_seen[sg][s]) {
            fprintf(f, "    u64 v%d = 0x%llXULL;%s\n", s,
                    (unsigned long long)(P->seg_seedhave[sg][s]
                                        ? P->seg_seed[sg][s] : 0),
                    P->seg_seedhave[sg][s]
                        ? "  /* seeded from the entry frame */" : "");
            decl_done[s] = 1;
        }
    /* slots first touched inside a merged fork's else region need their
       seed declarations here too (fork-side register-file state) */
    for (int k = 0; k < fks_n; k++) {
        SbFork *fk = &fks[k];
        if (!fk->used || fk->br_inst < lo_inst || fk->br_inst > hi_inst)
            continue;
        for (int e = 0; e < fk->seeds_n; e++) {
            if (fk->seeds[e].seg != fk->else_seg) continue;
            int slot = fk->seeds[e].slot;
            if (slot < 0 || slot >= SBC_MAX_SLOTS || decl_done[slot]) continue;
            fprintf(f, "    u64 v%d = 0x%llXULL;  /* seeded from the fork side */\n",
                    slot, (unsigned long long)(fk->seeds[e].have
                                              ? fk->seeds[e].val : 0));
            decl_done[slot] = 1;
        }
    }

    int inst = lo_inst;
    while (inst <= hi_inst) {
        /* structured periodic run starting at this instance? */
        int R_here = -1;
        for (int R = 0; R < P->runs_n; R++) {
            if (!P->runs[R].structured) continue;
            if (P->runs[R].start == inst &&
                P->ops[P->inst_op_first[inst]].seg == sg) {
                R_here = R;
                break;
            }
        }
        if (R_here >= 0) {
            int p = P->runs[R_here].period, K = P->runs[R_here].reps;
            int op0 = P->inst_op_first[inst];
            int op1 = P->inst_op_first[inst + p];
            int has_branch = 0;
            for (int oi = op0; oi < op1; oi++)
                if (P->ops[oi].op == SB_BRANCH) { has_branch = 1; break; }
            if (has_branch) {
                fprintf(f, "    u64 _i = 0;\n");
                fprintf(f, "    while (_i < %d) {  /* %dx period-%d run, "
                        "back-edge branch inside; count proven by trace */\n",
                        K, K, p);
            } else {
                fprintf(f, "    for (u64 _i = 0; _i < %d; _i++) {  "
                        "/* %dx period-%d run, count proven by trace */\n",
                        K, K, p);
            }
            for (int oi = op0; oi < op1; oi++) {
                SbcOp tmpl = P->ops[oi];
                DWORD64 v0 = 0, dd = 0;
                if (tmpl.op != SB_NOP && tmpl.op != SB_CMP &&
                    tmpl.op != SB_BRANCH && tmpl.op != SB_BINOP &&
                    tmpl.op != SB_VMEXIT &&
                    sb_fit_op(P, inst, p, K, oi - op0, &v0, &dd) &&
                    dd != 0) {
                    if (tmpl.expr_kind == 0)
                        snprintf(tmpl.expr, sizeof(tmpl.expr),
                                 "(0x%llXULL + _i*0x%llXULL)",
                                 (unsigned long long)v0,
                                 (unsigned long long)dd);
                    else
                        snprintf(tmpl.expr, sizeof(tmpl.expr),
                                 "(%s + _i*0x%llXULL)",
                                 P->ops[oi].expr,
                                 (unsigned long long)dd);
                }
                em_op_ind(f, &tmpl, 2, sg);
            }
            if (has_branch) fprintf(f, "        _i++;\n");
            fprintf(f, "    }\n");
            inst += K * p;
            continue;
        }

        /* fork-merged structural branch at this instance? */
        int fk_here[SBC_MAX_FORKS], nf = 0;
        for (int k = 0; k < fks_n && nf < SBC_MAX_FORKS; k++)
            if (fks[k].used && fks[k].br_inst == inst)
                fk_here[nf++] = k;
        if (nf > 0) {
            /* emit the branch instance's own ops first (its cmp / sync
               assigns / branch annotation): the structural if/else body
               starts at the NEXT instance, the divergent successor */
            {
                int q0 = P->inst_op_first[inst];
                int q1 = (inst + 1 < P->inst_n) ? P->inst_op_first[inst + 1]
                                                : P->n;
                for (int q = q0; q < q1; q++)
                    em_op_ind(f, &P->ops[q], 1, sg);
            }
            int fk_chain_map[SBC_MAX_FORKS];
            int nf_chain = 0;   /* forks emitted as if/else-if/else structure */
            for (int a = 1; a < nf; a++)
                for (int b = a; b > 0 &&
                        fks[fk_here[b - 1]].flip_mode >
                            fks[fk_here[b]].flip_mode; b--) {
                    int t = fk_here[b];
                    fk_here[b] = fk_here[b - 1];
                    fk_here[b - 1] = t;
                }
            for (int k = 0; k < nf; k++) {
                int byte_fk = (fks[fk_here[k]].flip_mode == 0);
                int jcc_last = (k == nf - 1);
                if (byte_fk || jcc_last) fk_chain_map[nf_chain++] = fk_here[k];
            }
            SbFork *f0 = &fks[fk_chain_map[0]];
            int taken_hi = f0->taken_hi;
            for (int k = 1; k < nf_chain; k++)
                if (fks[fk_chain_map[k]].taken_hi < taken_hi)
                    taken_hi = fks[fk_chain_map[k]].taken_hi;
            if (taken_hi < inst + 1) taken_hi = inst + 1;
            if (taken_hi > hi_inst + 1) taken_hi = hi_inst + 1;
            int taken_ops = 0;
            if (taken_hi > inst + 1 && taken_hi <= P->inst_n)
                taken_ops = P->inst_op_first[taken_hi] -
                            P->inst_op_first[inst + 1];
            int else_ops = 0;
            for (int k = 0; k < nf_chain; k++) {
                SbFork *fk = &fks[fk_chain_map[k]];
                if (fk->else_hi > fk->br_inst + 1)
                    else_ops += fk->inst_op_first[fk->else_hi] -
                                fk->inst_op_first[fk->br_inst + 1];
            }
            (*sites_out)++;

            /* locate the branch op of this instance for the annotation */
            DWORD64 br_rva = 0;
            int taken_flag = -1;
            {
                int q0 = P->inst_op_first[inst];
                int q1 = (inst + 1 < P->inst_n) ? P->inst_op_first[inst + 1]
                                                : P->n;
                for (int q = q0; q < q1; q++)
                    if (P->ops[q].op == SB_BRANCH) {
                        br_rva = P->ops[q].handler_rva;
                        taken_flag = P->ops[q].flag;
                        break;
                    }
            }
            fprintf(f, "    /* branch @RVA 0x%llX (instance %d): structural - "
                    "both sides recorded (taken side: linear trace, flag "
                    "0x%02X; else side(s): concolic fork(s), %d) */\n",
                    (unsigned long long)br_rva, inst,
                    taken_flag >= 0 ? (unsigned)taken_flag : 0, nf_chain);
            for (int k = 0; k < nf_chain; k++) {
                SbFork *fk = &fks[fk_chain_map[k]];
                if (fk->proof < 0)
                    fprintf(f, "    u64 _vmf%d = vmflg_%d();  /* recorded "
                            "condition flag: 0x%02llX (%s) */\n",
                            fk->idx, fk->idx,
                            (unsigned long long)fk->v_taken,
                            fk->flip_mode
                                ? "the branch handler's machine conditional "
                                  "(jcc) selected this side; VM-level predicate "
                                  "not provable - pinned"
                                : "predicate not provable over the recorded "
                                  "samples - pinned");
            }
            char cond[512];
            int proven0 = sb_cond_text(f0, conds, cond, sizeof(cond));
            if (proven0)
                fprintf(f, "    /* condition: operand predicate proven over "
                        "%d recorded cmp samples */\n",
                        conds[f0->proof].samples);
            if (nf_chain == 1 && taken_ops + else_ops > 600) {
                /* honest goto-form: regions too deep to nest */
                fprintf(f, "    if (!(%s)) goto L_sb%d_else;\n", cond, f0->idx);
                if (taken_hi > inst + 1)
                    sb_emit_region(f, P->ops, P->inst_op_first,
                                   inst + 1, taken_hi, 1, sg,
                                   fks, fks_n, conds, 1, hi_inst, sites_out);
                else
                    fprintf(f, "    /* taken side continues in the next "
                            "VM entry (segment) */\n");
                fprintf(f, "    goto L_sb%d_join;\n", f0->idx);
                fprintf(f, "L_sb%d_else:;\n", f0->idx);
                if (f0->else_hi > f0->br_inst + 1)
                    sb_emit_region(f, f0->ops, f0->inst_op_first,
                                   f0->br_inst + 1, f0->else_hi, 1, sg,
                                   NULL, 0, NULL, 2, -1, NULL);
                else
                    fprintf(f, "    /* else side empty in the recorded fork "
                            "chain */\n");
                if (f0->clipped)
                    fprintf(f, "    /* else side truncated at the VM exit; "
                            "the remainder of this side's chain is validated "
                            "in devirt_fork_%d_* (fork harness) */\n",
                            f0->idx);
                fprintf(f, "L_sb%d_join:;\n", f0->idx);
            } else {
                fprintf(f, "    if (%s) {\n", cond);
                if (taken_hi > inst + 1)
                    sb_emit_region(f, P->ops, P->inst_op_first,
                                   inst + 1, taken_hi, 2, sg,
                                   fks, fks_n, conds, 1, hi_inst, sites_out);
                else
                    fprintf(f, "        /* taken side continues in the next "
                            "VM entry (segment) */\n");
                for (int k = 0; k < nf_chain - 1; k++) {
                    SbFork *fk = &fks[fk_chain_map[k]];
                    fprintf(f, "    } else if (_vmf%d == 0x%02llXULL) {  "
                            "/* concolic fork (byte flip) */\n",
                            fk->idx, (unsigned long long)fk->v_else);
                    if (fk->else_hi > fk->br_inst + 1)
                        sb_emit_region(f, fk->ops, fk->inst_op_first,
                                       fk->br_inst + 1, fk->else_hi, 2, sg,
                                       NULL, 0, NULL, 2, -1, NULL);
                    else
                        fprintf(f, "        /* else side empty in the recorded "
                                "fork chain */\n");
                    if (fk->clipped)
                        fprintf(f, "        /* truncated at the VM exit; "
                                "remainder validated in devirt_fork_%d_* */\n",
                                fk->idx);
                }
                {
                    SbFork *fk = &fks[fk_chain_map[nf_chain - 1]];
                    fprintf(f, "    } else {  /* %s; any other condition "
                            "value: no recorded side (honest gap) */\n",
                            fk->flip_mode
                                ? "concolic fork: the branch handler's "
                                  "machine conditional flipped"
                                : "concolic fork (byte flip)");
                    if (fk->else_hi > fk->br_inst + 1)
                        sb_emit_region(f, fk->ops, fk->inst_op_first,
                                       fk->br_inst + 1, fk->else_hi, 2, sg,
                                       NULL, 0, NULL, 2, -1, NULL);
                    else
                        fprintf(f, "        /* else side empty in the recorded "
                                "fork chain */\n");
                    if (fk->clipped)
                        fprintf(f, "        /* truncated at the VM exit; "
                                "remainder validated in devirt_fork_%d_* */\n",
                                fk->idx);
                    for (int k = 0; k < nf; k++) {
                        int extra = 1;
                        for (int c2 = 0; c2 < nf_chain; c2++)
                            if (fk_chain_map[c2] == fk_here[k]) { extra = 0; break; }
                        if (extra)
                            fprintf(f, "        /* additional flipped side: "
                                    "devirt_fork_%d_* (fork harness) */\n",
                                    fks[fk_here[k]].idx);
                    }
                    fprintf(f, "    }\n");
                }
            }
            inst = taken_hi;
            continue;
        }

        int q0 = P->inst_op_first[inst];
        int q1 = (inst + 1 < P->inst_n) ? P->inst_op_first[inst + 1] : P->n;
        for (int q = q0; q < q1; q++)
            em_op_ind(f, &P->ops[q], 1, sg);
        inst++;
    }
    if (P->ops[a1].op != SB_VMEXIT) {
        fprintf(f, "    /* recorded prefix ends here (recorder budget) */\n");
        fprintf(f, "    return 0;\n");
    }
    fprintf(f, "}\n");
    return 1;
}

/* emit the fork-harness functions: a straight-line listing of the fork's own
   chain (all its segments) - this is what validates the other branch side
   step-by-step against the fork's recorded journal */
static void sb_emit_fork_fns(FILE *f, SbFork *fk)
{
    int seg_first_op[SBC_MAX_SEGS], seg_last_op[SBC_MAX_SEGS],
        seg_hi_inst[SBC_MAX_SEGS];
    int seg_n = 0;
    {
        int cur = 0;
        seg_first_op[0] = 0;
        for (int i = 0; i < fk->ops_n && cur < SBC_MAX_SEGS - 1; i++) {
            if (fk->ops[i].op == SB_VMEXIT) {
                seg_last_op[cur] = i;
                seg_hi_inst[cur] = fk->ops[i].inst;
                cur++;
                seg_first_op[cur] = i + 1;
            }
        }
        if (cur > 0 && seg_first_op[cur] < fk->ops_n) {
            seg_last_op[cur] = fk->ops_n - 1;
            seg_hi_inst[cur] = fk->ops[fk->ops_n - 1].inst;
            seg_n = cur + 1;
        } else {
            if (cur == 0) {
                seg_last_op[0] = fk->ops_n - 1;
                seg_hi_inst[0] = fk->ops_n ? fk->ops[fk->ops_n - 1].inst : 0;
            }
            seg_n = (cur == 0) ? 1 : cur;
        }
        fk->seg_n = seg_n;
    }
    for (int sg = 0; sg < seg_n; sg++) {
        int a0 = seg_first_op[sg], a1 = seg_last_op[sg];
        if (a0 > a1 || a0 >= fk->ops_n) continue;
        int ret_id = fk->idx * 1000 + sg;
        fprintf(f, "\nstatic u64 devirt_fork_%d_%d(void) {\n", fk->idx, sg);
        for (int s = 0; s < SBC_MAX_SLOTS; s++) {
            DWORD64 bit = (DWORD64)(sg * SBC_MAX_SLOTS + s);
            if (!(fk->slot_seen[bit >> 3] & (1u << (bit & 7)))) continue;
            DWORD64 seed = 0;
            for (int e = 0; e < fk->seeds_n; e++)
                if (fk->seeds[e].seg == sg && fk->seeds[e].slot == s) {
                    seed = fk->seeds[e].have ? fk->seeds[e].val : 0;
                    break;
                }
            fprintf(f, "    u64 v%d = 0x%llXULL;\n", s,
                    (unsigned long long)seed);
        }
        int lo_inst = fk->ops[a0].inst;
        int hi_inst = seg_hi_inst[sg];
        for (int t = lo_inst; t <= hi_inst && t + 1 <= fk->inst_n; t++) {
            int o0 = fk->inst_op_first[t],
                o1 = fk->inst_op_first[t + 1];
            for (int q = o0; q < o1; q++)
                em_op_ind(f, &fk->ops[q], 1, ret_id);
        }
        if (fk->ops[a1].op != SB_VMEXIT) {
            fprintf(f, "    /* fork prefix ends here (budget) */\n");
            fprintf(f, "    return 0;\n");
        }
        fprintf(f, "}\n");
    }
}

static void sb_emit_header(FILE *f, SbcProg *P, VmModel *m, int nslots,
                           int loops_structured, SbFork *fks, int fks_n,
                           int branches_total);

int vmp_run_poly(VmRecorder *r, VmModel *m, VmHandlerStats *hst,
                 VmSemanticsSet *sem, VmBranchInventory *br,
                 const char (*fork_paths)[MAX_PATH], int fork_n,
                 const VmForkInfo *fork_infos, int fork_infos_n,
                 const char *out_dir, const char *pe_path,
                 VmPseudocode *out)
{
    memset(out, 0, sizeof(*out));
    if (!r || !m || !m->found || !hst || !hst->count) {
        snprintf(out->error, sizeof(out->error), "no VM model / chain");
        vmp_write_json(out, NULL);
        return 0;
    }
    VmsReplay *rp = vms_replay_open(r, pe_path);
    if (!rp) {
        snprintf(out->error, sizeof(out->error), "replay open failed");
        vmp_write_json(out, NULL);
        return 0;
    }

    static SbcProg P;      /* ~10 MB, keep off the stack */
    if (!sbc_decode(r, rp, m, hst, sem, br, &P)) {
        snprintf(out->error, sizeof(out->error), "%s", P.reason);
        vms_replay_close(rp);
        vmp_write_json(out, NULL);
        return 0;
    }
    sbc_structure(&P, hst);
    vms_replay_close(rp);

    int loops_structured = 0;
    for (int R = 0; R < P.runs_n; R++)
        if (P.runs[R].structured) loops_structured++;

    /* condition proofs over all recorded cmp samples */
    static SbCond conds[SBC_MAX_CONDS];
    int conds_n = 0;
    memset(conds, 0, sizeof(conds));
    sb_build_conds(&P, conds, &conds_n);

    /* fork table: align + decode every concolic fork trace */
    static SbFork fks[SBC_MAX_FORKS];
    int fks_n = 0;
    int forks_seen = 0, forks_nodiv = 0, forks_inrun = 0;
    for (int i = 0; i < fork_n && fks_n < SBC_MAX_FORKS; i++) {
        if (!fork_paths || !fork_paths[i][0]) continue;
        if (i >= fork_infos_n || !fork_infos[i].branch_rva) continue;
        forks_seen++;
        if (getenv("VMP_DEBUG8"))
            printf("[p2p5-fk-in] i=%d mode=%d br=0x%llX cond=0x%llX occ=%d "
                   "to=0x%llX jcc=0x%llX\n",
                   i, fork_infos[i].flip_mode,
                   (unsigned long long)fork_infos[i].branch_rva,
                   (unsigned long long)fork_infos[i].cond_addr,
                   fork_infos[i].wp_occurrence,
                   (unsigned long long)fork_infos[i].wp_invert_to,
                   (unsigned long long)fork_infos[i].flip_jcc_va);
        SbFork *fk = &fks[fks_n];
        int runs_hit = 0;
        if (!sb_fork_load(&P, m, sem, br, fork_paths[i], &fork_infos[i],
                          pe_path, fk, conds, conds_n, &runs_hit)) {
            forks_nodiv++;
            if (runs_hit) forks_inrun++;
            if (getenv("VMP_DEBUG8"))
                printf("[p2p5-fk-rej] i=%d pre=%d br=%d note=%s\n",
                       i, fk->br_inst, fk->taken_lo, fk->note);
            continue;
        }
        int dup = 0;
        for (int k = 0; k < fks_n; k++)
            if (fks[k].br_inst == fk->br_inst &&
                fks[k].v_else == fk->v_else &&
                fks[k].taken_lo == fk->taken_lo) { dup = 1; break; }
        if (dup) { sb_fork_free(fk); continue; }
        fk->idx = fks_n;
        fk->fork_seq = i;
        fks_n++;
    }

    if (getenv("VMP_DEBUG8")) {
        int conds_proven_n = 0;
        for (int i = 0; i < conds_n; i++)
            if (conds[i].pred >= 0) conds_proven_n++;
        printf("[p2p5] ops=%d instances=%d runs=%d(%d structured) calls=%d "
               "loads=%d assigns=%d degraded=%d bound=%d segs=%d "
               "conds=%d(proven %d) forks=%d/%d (nodiv %d, inrun %d)\n",
               P.n, P.inst_n, P.runs_n, loops_structured, P.calls_n,
               P.lds_n, P.assigns_n, P.ops_degraded, P.ops_bound, P.seg_n,
               conds_n, conds_proven_n,
               fks_n, forks_seen, forks_nodiv, forks_inrun);
        for (int k = 0; k < fks_n; k++)
            printf("[p2p5-fork] idx=%d seq=%d br_inst=%d taken=[%d,%d) "
                   "else=[%d,%d) v_taken=0x%02llX v_else=0x%02llX "
                   "proof=%d clipped=%d else_seg=%d\n",
                   fks[k].idx, fks[k].fork_seq, fks[k].br_inst,
                   fks[k].taken_lo, fks[k].taken_hi,
                   fks[k].br_inst + 1, fks[k].else_hi,
                   (unsigned long long)fks[k].v_taken,
                   (unsigned long long)fks[k].v_else,
                   fks[k].proof, fks[k].clipped, fks[k].else_seg);
    }

    /* ---------- segment table -------------------------------------------- */
    static int seg_first_op[SBC_MAX_SEGS], seg_last_op[SBC_MAX_SEGS],
               seg_hi_inst[SBC_MAX_SEGS];
    {
        int cur = 0;
        seg_first_op[0] = 0;
        for (int i = 0; i < P.n && cur < SBC_MAX_SEGS - 1; i++) {
            P.ops[i].seg = cur;
            if (P.ops[i].op == SB_VMEXIT) {
                seg_last_op[cur] = i;
                seg_hi_inst[cur] = P.ops[i].inst;
                cur++;
                seg_first_op[cur] = i + 1;
            }
        }
        if (cur > 0 && seg_first_op[cur] < P.n) {
            seg_last_op[cur] = P.n - 1;
            seg_hi_inst[cur] = P.ops[P.n - 1].inst;
            P.seg_n = cur + 1;
        } else {
            if (cur == 0) {
                seg_last_op[0] = P.n - 1;
                seg_hi_inst[0] = P.ops[P.n - 1].inst;
            }
            P.seg_n = (cur == 0) ? 1 : cur;
        }
    }

    int branches_total = 0;
    for (int i = 0; i < P.n; i++)
        if (P.ops[i].op == SB_BRANCH) branches_total++;

    int nslots = 0;
    for (int s = 0; s < SBC_MAX_SLOTS; s++)
        for (int sg2 = 0; sg2 < SBC_MAX_SEGS; sg2++)
            if (P.seg_slot_seen[sg2][s]) { nslots++; break; }

    char path_src[MAX_PATH];
    snprintf(path_src, sizeof(path_src),
             VMP_PATH_FMT "devirtualized_pseudocode.c", out_dir);
    snprintf(out->path_source, sizeof(out->path_source), "%s", path_src);

    out->pseudo_ops = P.n;
    out->handlers_listed = 0;
    out->instances_listed = P.inst_n;
    out->has_loop = (loops_structured > 0);
    out->has_call = (P.calls_n > 0);
    out->named_vars = nslots;
    out->forks_merged = fks_n;

#ifdef _WIN32
    /* ---------- emit (validation skipped: no cc on Windows) -------------- */
    {
        FILE *f = fopen(path_src, "w");
        if (!f) {
            snprintf(out->error, sizeof(out->error),
                     "cannot write %s", path_src);
            vmp_write_json(out, NULL);
            return 0;
        }
        int sites = 0;
        sb_emit_header(f, &P, m, nslots, loops_structured,
                       fks, fks_n, branches_total);
        for (int sg = 0; sg < P.seg_n && sg < SBC_MAX_SEGS; sg++) {
            if (seg_first_op[sg] > seg_last_op[sg] ||
                seg_first_op[sg] >= P.n) continue;
            char fn[48];
            snprintf(fn, sizeof(fn), "devirt_entry_%d", sg);
            sb_emit_segment(f, &P, seg_first_op, seg_last_op, seg_hi_inst,
                            sg, fn, fks, fks_n, conds, &sites);
        }
        for (int k = 0; k < fks_n; k++)
            sb_emit_fork_fns(f, &fks[k]);
        fclose(f);
        out->branches_structural = sites;
        out->branches_comment =
            branches_total > sites ? branches_total - sites : 0;
        for (int k = 0; k < fks_n; k++) {
            if (fks[k].proof >= 0) out->conds_proven++;
            else out->conds_pinned++;
        }
        out->has_if_else = (sites > 0);
        out->validation_compiled = 0;
        out->validation_ran = 0;
        snprintf(out->verdict, sizeof(out->verdict),
                 "source generated; compile validation skipped (no cc)");
        out->generated = 1;
        vmp_write_json(out, NULL);
        {
            VmStackModelSummary sms;
            memset(&sms, 0, sizeof(sms));
            sms.ops = P.n;
            sms.ops_bound = P.ops_bound;
            sms.ops_degraded = P.ops_degraded;
            sms.loops = loops_structured;
            sms.calls = P.calls_n;
            sms.branches = branches_total;
            sms.branches_structural = sites;
            sms.branches_comment =
                branches_total > sites ? branches_total - sites : 0;
            sms.conds_proven = out->conds_proven;
            sms.conds_pinned = out->conds_pinned;
            sms.forks_merged = fks_n;
            sms.blocks = P.seg_n;
            sms.vstack_anchor = m->vm_stack_base;
            snprintf(sms.error, sizeof(sms.error),
                     "validation not run on Windows");
            char jp[MAX_PATH];
            snprintf(jp, sizeof(jp), VMP_PATH_FMT "vm_stack_model.json",
                     out_dir);
            vmsbc_write_json(&sms, m, jp);
        }
        for (int k = 0; k < fks_n; k++) sb_fork_free(&fks[k]);
        return 1;
    }
#else
    /* ---------- emit + validate (one proven->pinned downgrade retry) ----- */
    char path_val[MAX_PATH], path_bin[MAX_PATH], path_exp[MAX_PATH];
    snprintf(path_val, sizeof(path_val),
             VMP_PATH_FMT "pseudocode_validate_main.c", out_dir);
    snprintf(path_bin, sizeof(path_bin),
             VMP_PATH_FMT "pseudocode_validated", out_dir);
    snprintf(path_exp, sizeof(path_exp),
             VMP_PATH_FMT "pseudocode_expected_assigns.txt", out_dir);

#define SB_CMP_CAP 262144
    char (*exp_nm)[32] = (char (*)[32])malloc(sizeof(char[32]) * SB_CMP_CAP);
    unsigned long long *exp_v =
        (unsigned long long *)malloc(sizeof(unsigned long long) * SB_CMP_CAP);
    int *exp_sec = (int *)malloc(sizeof(int) * SB_CMP_CAP);
    char (*got_nm)[32] = (char (*)[32])malloc(sizeof(char[32]) * SB_CMP_CAP);
    unsigned long long *got_v =
        (unsigned long long *)malloc(sizeof(unsigned long long) * SB_CMP_CAP);
    int *got_sec = (int *)malloc(sizeof(int) * SB_CMP_CAP);
    if (!exp_nm || !exp_v || !exp_sec || !got_nm || !got_v || !got_sec) {
        free(exp_nm); free(exp_v); free(exp_sec);
        free(got_nm); free(got_v); free(got_sec);
        for (int k = 0; k < fks_n; k++) sb_fork_free(&fks[k]);
        snprintf(out->error, sizeof(out->error), "oom");
        vmp_write_json(out, NULL);
        return 0;
    }

    int sites = 0, mism = 0, linear_mism = 0, ran_ok = 0;
    int fork_mism[SBC_MAX_FORKS], fork_cmp_n[SBC_MAX_FORKS];
    int exp_n = 0, got_n = 0;

    for (int attempt = 0; attempt < 2; attempt++) {
        sites = 0;
        linear_mism = 0;
        for (int k = 0; k < fks_n; k++) { fork_mism[k] = 0; fork_cmp_n[k] = 0; }
        exp_n = 0; got_n = 0; mism = 0; ran_ok = 0;

        /* ---- emit the listing ---- */
        FILE *f = fopen(path_src, "w");
        if (!f) {
            snprintf(out->error, sizeof(out->error),
                     "cannot write %s", path_src);
            vmp_write_json(out, NULL);
            free(exp_nm); free(exp_v); free(exp_sec);
            free(got_nm); free(got_v); free(got_sec);
            for (int k = 0; k < fks_n; k++) sb_fork_free(&fks[k]);
            return 0;
        }
        sb_emit_header(f, &P, m, nslots, loops_structured,
                       fks, fks_n, branches_total);
        for (int sg = 0; sg < P.seg_n && sg < SBC_MAX_SEGS; sg++) {
            if (seg_first_op[sg] > seg_last_op[sg] ||
                seg_first_op[sg] >= P.n) continue;
            char fn[48];
            snprintf(fn, sizeof(fn), "devirt_entry_%d", sg);
            sb_emit_segment(f, &P, seg_first_op, seg_last_op, seg_hi_inst,
                            sg, fn, fks, fks_n, conds, &sites);
        }
        for (int k = 0; k < fks_n; k++)
            sb_emit_fork_fns(f, &fks[k]);
        fclose(f);

        /* ---- expected assignment stream (linear + one section per fork) -- */
        FILE *ef = fopen(path_exp, "w");
        if (ef) {
            for (int i = 0; i < P.assigns_n; i++)
                fprintf(ef, "v%d=%llu\n", P.assigns[i].slot,
                        (unsigned long long)P.assigns[i].val);
            for (int k = 0; k < fks_n; k++) {
                fprintf(ef, "FORK %d\n", fks[k].idx);
                for (int i = 0; i < fks[k].assigns_n; i++)
                    fprintf(ef, "v%d=%llu\n", fks[k].assigns[i].slot,
                            (unsigned long long)fks[k].assigns[i].val);
            }
            fclose(ef);
        }
        {
            FILE *efr = fopen(path_exp, "r");
            int cur_sec = -1;
            char line[512];
            if (efr) {
                while (fgets(line, sizeof(line), efr) &&
                       exp_n < SB_CMP_CAP) {
                    int fk_id;
                    if (sscanf(line, "FORK %d", &fk_id) == 1) {
                        cur_sec = fk_id;
                        continue;
                    }
                    char nm[32];
                    unsigned long long v;
                    if (sscanf(line, "%31[^=]=%llu", nm, &v) == 2 &&
                        strncmp(nm, "FORK", 4) != 0) {
                        snprintf(exp_nm[exp_n], 32, "%s", nm);
                        exp_v[exp_n] = v;
                        exp_sec[exp_n] = cur_sec;
                        exp_n++;
                    }
                }
                fclose(efr);
            }
        }

        /* ---- validation harness ---- */
        FILE *vf = fopen(path_val, "w");
        if (vf) {
            fprintf(vf, "#include <stdio.h>\n#include <stdlib.h>\n");
            fprintf(vf, "#define VM_VALIDATE\n");
            const char *src_basename = strrchr(out->path_source, '/');
            src_basename = src_basename ? src_basename + 1 : out->path_source;
            fprintf(vf, "#include \"%s\"\n", src_basename);
            fprintf(vf, "int main(void) {\n");
            for (int sg = 0; sg < P.seg_n && sg < SBC_MAX_SEGS; sg++) {
                if (seg_first_op[sg] > seg_last_op[sg] ||
                    seg_first_op[sg] >= P.n) continue;
                fprintf(vf, "    u64 r%d = devirt_entry_%d(); (void)r%d;\n",
                        sg, sg, sg);
            }
            for (int k = 0; k < fks_n; k++) {
                fprintf(vf, "    printf(\"FORK %%d\\n\", %d);\n",
                        fks[k].idx);
                for (int sg = 0; sg < fks[k].seg_n; sg++)
                    fprintf(vf,
                            "    u64 fk%d_%d = devirt_fork_%d_%d(); "
                            "(void)fk%d_%d;\n",
                            fks[k].idx, sg, fks[k].idx, sg,
                            fks[k].idx, sg);
            }
            fprintf(vf, "    printf(\"FINAL 0 CALLS 0\\n\");\n");
            fprintf(vf, "    return 0;\n}\n");
            fclose(vf);
        }
        char cmd[640];
        snprintf(cmd, sizeof(cmd),
                 "gcc -O0 -fwrapv -w -o \"%s\" \"%s\" 2> \"%s/pseudocode_gcc.log\"",
                 path_bin, path_val, out_dir);
        int rc = system(cmd);
        out->validation_compiled = (rc == 0);
        if (rc != 0) {
            snprintf(out->error, sizeof(out->error),
                     "pseudocode did not compile (see pseudocode_gcc.log)");
            snprintf(out->verdict, sizeof(out->verdict), "compile-failed");
            vmp_write_json(out, NULL);
            free(exp_nm); free(exp_v); free(exp_sec);
            free(got_nm); free(got_v); free(got_sec);
            for (int k = 0; k < fks_n; k++) sb_fork_free(&fks[k]);
            return 0;
        }
        snprintf(cmd, sizeof(cmd),
                 "\"%s\" > \"%s/pseudocode_run.log\" 2>&1", path_bin, out_dir);
        rc = system(cmd);
        out->validation_ran = (rc == 0);
        ran_ok = (rc == 0);

        /* ---- parse the run log ---- */
        {
            char lp[MAX_PATH];
            snprintf(lp, sizeof(lp), VMP_PATH_FMT "pseudocode_run.log",
                     out_dir);
            FILE *lf = fopen(lp, "r");
            int cur_sec = -1;
            if (lf) {
                char line[512];
                while (fgets(line, sizeof(line), lf) &&
                       got_n < SB_CMP_CAP) {
                    int fk_id;
                    if (sscanf(line, "FORK %d", &fk_id) == 1) {
                        cur_sec = fk_id;
                        continue;
                    }
                    char nm[32];
                    unsigned long long v;
                    if (sscanf(line, "%31[^=]=%llu", nm, &v) == 2 &&
                        strncmp(nm, "ret", 3) != 0 &&
                        strcmp(nm, "FINAL") != 0) {
                        snprintf(got_nm[got_n], 32, "%s", nm);
                        got_v[got_n] = v;
                        got_sec[got_n] = cur_sec;
                        got_n++;
                    }
                }
                fclose(lf);
            }
        }

        /* ---- step compare, section aware ---- */
        {
            char dp[MAX_PATH];
            snprintf(dp, sizeof(dp), VMP_PATH_FMT "pseudocode_diff.txt",
                     out_dir);
            FILE *df = fopen(dp, "w");
            int nmax = exp_n > got_n ? exp_n : got_n;
            for (int i = 0; i < nmax; i++) {
                int sec = i < exp_n ? exp_sec[i] : -2;
                const char *en = i < exp_n ? exp_nm[i] : "(missing)";
                unsigned long long ev = i < exp_n ? exp_v[i] : 0;
                const char *gn = i < got_n ? got_nm[i] : "(missing)";
                unsigned long long gv = i < got_n ? got_v[i] : 0;
                int gsec = i < got_n ? got_sec[i] : -2;
                int bad = (strcmp(en, gn) || ev != gv || sec != gsec);
                if (bad) {
                    mism++;
                    if (sec == -1 || gsec == -1) linear_mism++;
                    else if (sec >= 0 && sec < SBC_MAX_FORKS)
                        fork_mism[sec]++;
                    if (df)
                        fprintf(df, "step %d (sec %d/%d): MISMATCH expected "
                                "%s=%llu got %s=%llu\n",
                                i, sec, gsec, en, ev, gn, gv);
                } else {
                    if (sec == -1) out->states_compared++;
                    else if (sec >= 0 && sec < SBC_MAX_FORKS)
                        fork_cmp_n[sec]++;
                    if (df)
                        fprintf(df, "step %d (sec %d): ok %s=%llu\n",
                                i, sec, en, ev);
                }
            }
            if (df) fclose(df);
        }
        if (!ran_ok) { mism++; linear_mism++; }
        if (P.assigns_full) { mism++; linear_mism++; }

        /* ---- retry once: downgrade proven conditions that failed -------- */
        if (mism == 0 || attempt == 1) break;
        int downgraded = 0;
        for (int k = 0; k < fks_n; k++) {
            if (fks[k].proof < 0) continue;
            int hurt = linear_mism || fork_mism[fks[k].idx];
            if (hurt) {
                fks[k].proof = -1;
                downgraded++;
            }
        }
        if (!downgraded) break;
        if (getenv("VMP_DEBUG9"))
            printf("[p2p5] retry: %d proven conditions downgraded to "
                   "pinned after validation mismatches\n", downgraded);
    }

    out->branches_structural = sites;
    out->branches_comment =
        branches_total > sites ? branches_total - sites : 0;
    for (int k = 0; k < fks_n; k++) {
        if (fks[k].proof >= 0) out->conds_proven++;
        else out->conds_pinned++;
        out->forks_validated += (fork_mism[k] == 0 && ran_ok);
        out->fork_states_compared += (DWORD64)fork_cmp_n[k];
    }
    out->has_if_else = (sites > 0);
    out->mismatches = (DWORD64)mism;
    snprintf(out->verdict, sizeof(out->verdict),
             mism == 0
                 ? (fks_n
                    ? "deterministic replay equivalent (step assignments, "
                      "both branch sides)"
                    : "deterministic replay equivalent (step assignments)")
                 : "mismatches present");
    out->generated = 1;

    {
        VmStackModelSummary sms;
        memset(&sms, 0, sizeof(sms));
        sms.ops = P.n;
        sms.ops_bound = P.ops_bound;
        sms.ops_degraded = P.ops_degraded;
        sms.loops = loops_structured;
        sms.calls = P.calls_n;
        sms.branches = branches_total;
        sms.branches_structural = sites;
        sms.branches_comment =
            branches_total > sites ? branches_total - sites : 0;
        sms.conds_proven = out->conds_proven;
        sms.conds_pinned = out->conds_pinned;
        sms.forks_merged = fks_n;
        sms.forks_validated = out->forks_validated;
        sms.forks_mismatches = 0;
        for (int k = 0; k < fks_n; k++)
            sms.forks_mismatches += fork_mism[k];
        sms.blocks = P.seg_n;
        sms.vstack_anchor = m->vm_stack_base;
        if (P.assigns_full)
            snprintf(sms.error, sizeof(sms.error),
                     "assignment journal truncated at %d entries",
                     SBC_MAX_ASSIGN);
        char jp[MAX_PATH];
        snprintf(jp, sizeof(jp), VMP_PATH_FMT "vm_stack_model.json", out_dir);
        vmsbc_write_json(&sms, m, jp);
    }
    vmp_write_json(out, NULL);
    if (getenv("VMP_DEBUG9"))
        printf("[p2p5-val] exp=%d got=%d mism=%d (linear %d) ran=%d "
               "sites=%d forks=%d/%d\n",
               exp_n, got_n, mism, linear_mism, out->validation_ran,
               sites, out->forks_validated, fks_n);
    free(exp_nm); free(exp_v); free(exp_sec);
    free(got_nm); free(got_v); free(got_sec);
    for (int k = 0; k < fks_n; k++) sb_fork_free(&fks[k]);
    return mism == 0;
#endif
}

/* the listing file header: preamble, pins (calls / loads / condition flags),
   and the human-readable provenance summary */
static void sb_emit_header(FILE *f, SbcProg *P, VmModel *m, int nslots,
                           int loops_structured, SbFork *fks, int fks_n,
                           int branches_total)
{
    fprintf(f, "/*\n");
    fprintf(f, " * devirtualized pseudocode - recovered from the live-captured\n");
    fprintf(f, " * VMProtect 3.x ultra run by the VM-stack model for stack-\n");
    fprintf(f, " * carried bytecode (poly dispatch: VIP on the machine stack,\n");
    fprintf(f, " * VSP=rsp, register file in fixed frame slots v0..v%d).\n",
            SBC_MAX_SLOTS - 1);
    fprintf(f, " *\n");
    fprintf(f, " * %d handlers, %d recorded handler instances -> %d stack ops\n",
            m ? m->handler_count : 0, P->inst_n, P->n);
    fprintf(f, " * (%d provenance-bound, %d pinned to journal constants),\n",
            P->ops_bound, P->ops_degraded);
    fprintf(f, " * %d periodic runs -> %d structured loops, %d native calls,\n",
            P->runs_n, loops_structured, P->calls_n);
    fprintf(f, " * %d memory loads, %d VM entries (segments), %d register-file\n",
            P->lds_n, P->seg_n, nslots);
    fprintf(f, " * variables.\n");
    fprintf(f, " *\n");
    fprintf(f, " * Branches: %d branch instances; %d merged structurally\n",
            branches_total, 0);
    fprintf(f, " * (if/else with BOTH recorded sides, concolic-fork merge;\n");
    fprintf(f, " * conditions operand-proven where a unique predicate fits all\n");
    fprintf(f, " * recorded samples, pinned to recorded flags otherwise), the\n");
    fprintf(f, " * rest stay annotated comments. devirt_fork_* functions are the\n");
    fprintf(f, " * straight-line replay of each concolic fork chain: the OTHER\n");
    fprintf(f, " * side of every merged branch, step-validated against the fork's\n");
    fprintf(f, " * own recorded journal.\n");
    fprintf(f, " *\n");
    fprintf(f, " * vmcall_N() / vm_ld_N() / vmflg_N() return the values recorded\n");
    fprintf(f, " * for that call/load/condition site: this file is a deterministic\n");
    fprintf(f, " * replay of the recorded execution. Validation compiles it, runs\n");
    fprintf(f, " * it and compares every vN assignment step-by-step against the\n");
    fprintf(f, " * trace journal (pseudocode_validation.json).\n");
    fprintf(f, " */\n\n");
    fprintf(f, "typedef unsigned char u8;\n");
    fprintf(f, "typedef unsigned long long u64;\n\n");
    fprintf(f, "#ifdef VM_VALIDATE\n#include <stdio.h>\n");
    fprintf(f, "#define VTRACE(n,v) printf(\"%%s=%%llu\\n\", n, (unsigned long long)(v))\n");
    fprintf(f, "#else\n#define VTRACE(n,v) ((void)0)\n#endif\n\n");
    fprintf(f, "static u64 rol(u64 v, u64 k) { k &= 63; return k ? "
            "((v << k) | (v >> (64 - k))) : v; }\n\n");

    fprintf(f, "/* native call sites, recorded return values (pins) */\n");
    for (int c = 0; c < P->calls_n; c++)
        fprintf(f, "static u64 vmcall_%d(u64 rva) { (void)rva; return 0x%llXULL; }"
                "  /* target @RVA 0x%llX */\n",
                c, (unsigned long long)P->calls[c].ret,
                (unsigned long long)(P->calls[c].target - P->image_base));
    fprintf(f, "\n");
    fprintf(f, "/* memory loads observed in the recorded run (pins) */\n");
    for (int l = 0; l < P->lds_n; l++)
        fprintf(f, "static u64 vm_ld_%d(u64 rva) { (void)rva; return 0x%llXULL; }"
                "  /* addr @RVA 0x%llX */\n",
                l, (unsigned long long)P->lds[l].val,
                (unsigned long long)(P->lds[l].addr - P->image_base));
    fprintf(f, "\n");
    if (fks && fks_n) {
        fprintf(f, "/* recorded condition flags for branches whose predicate\n");
        fprintf(f, " * could not be proven over the recorded samples (pins) */\n");
        for (int k = 0; k < fks_n; k++)
            if (fks[k].used && fks[k].proof < 0)
                fprintf(f, "static u64 vmflg_%d(void) { return 0x%02llXULL; }"
                        "  /* cond slot 0x%llX, taken side of the merged branch"
                        " at instance %d */\n",
                        fks[k].idx, (unsigned long long)fks[k].v_taken,
                        (unsigned long long)fks[k].cond_addr,
                        fks[k].br_inst);
        fprintf(f, "\n");
    }
}

int vmsbc_write_json(const VmStackModelSummary *s, VmModel *m,
                     const char *path)
{
    if (!path) return 0;
    FILE *f = fopen(path, "w");
    if (!f) return 0;
    fprintf(f, "{\n");
    fprintf(f, "  \"model\": \"%s\",\n",
            m && m->vm_poly ? "stack-carried (poly) bytecode" : "table");
    if (s) {
        fprintf(f, "  \"ops\": %d,\n", s->ops);
        fprintf(f, "  \"ops_bound\": %d,\n", s->ops_bound);
        fprintf(f, "  \"ops_degraded\": %d,\n", s->ops_degraded);
        fprintf(f, "  \"loops\": %d,\n", s->loops);
        fprintf(f, "  \"calls\": %d,\n", s->calls);
        fprintf(f, "  \"branches\": %d,\n", s->branches);
        fprintf(f, "  \"branches_structural\": %d,\n", s->branches_structural);
        fprintf(f, "  \"branches_comment\": %d,\n", s->branches_comment);
        fprintf(f, "  \"conditions_proven\": %d,\n", s->conds_proven);
        fprintf(f, "  \"conditions_pinned\": %d,\n", s->conds_pinned);
        fprintf(f, "  \"forks_merged\": %d,\n", s->forks_merged);
        fprintf(f, "  \"forks_validated\": %d,\n", s->forks_validated);
        fprintf(f, "  \"forks_mismatches\": %d,\n", s->forks_mismatches);
        fprintf(f, "  \"segments\": %d,\n", s->blocks);
        fprintf(f, "  \"vstack_anchor\": \"0x%llX\",\n",
                (unsigned long long)s->vstack_anchor);
    }
    if (m) {
        fprintf(f, "  \"vm_stack_base\": \"0x%llX\",\n",
                (unsigned long long)m->vm_stack_base);
        fprintf(f, "  \"vm_ctx_base\": \"0x%llX\",\n",
                (unsigned long long)m->vm_ctx_base);
        fprintf(f, "  \"vm_ctx_slots\": %d,\n", m->vm_ctx_slots);
    }
    if (s && s->error[0]) {
        fprintf(f, "  \"error\": \"");
        vj_escape(f, s->error);
        fprintf(f, "\"\n");
    } else {
        fprintf(f, "  \"error\": null\n");
    }
    fprintf(f, "}\n");
    fclose(f);
    return 1;
}

/* ---- P2.6 helper: one .text VM-entry chain -> listing + ground truth ------- */

/* prefix rename so per-entry pins live in their own namespace */
static void sb_rename_tok(char *expr, size_t cap, const char *tok,
                          const char *newtok)
{
    if (!expr || !expr[0]) return;
    char out[640];
    size_t i = 0, w = 0;
    size_t tl = strlen(tok), nl = strlen(newtok);
    while (expr[i] && w + nl + 2 < sizeof(out)) {
        if (!strncmp(expr + i, tok, tl)) {
            memcpy(out + w, newtok, nl);
            w += nl;
            i += tl;
            continue;
        }
        out[w++] = expr[i++];
    }
    out[w] = 0;
    snprintf(expr, cap, "%s", out);
}

int vmsbc_entry_listing(VmRecorder *r, VmModel *m, VmHandlerStats *hst,
                        VmSemanticsSet *sem, VmBranchInventory *br,
                        const char *pe_path, FILE *src, FILE *exp_assigns,
                        const char *fn_name, int pin_prefix,
                        int *out_ops, int *out_segments)
{
    if (out_ops) *out_ops = 0;
    if (out_segments) *out_segments = 0;
    if (!r || !m || !m->found || !hst || !hst->count || !src || !exp_assigns)
        return 0;
    VmsReplay *rp = vms_replay_open(r, pe_path);
    if (!rp) return 0;
    static SbcProg Pe;      /* reused per entry (~10 MB) */
    if (!sbc_decode(r, rp, m, hst, sem, br, &Pe)) {
        vms_replay_close(rp);
        return 0;
    }
    sbc_structure(&Pe, hst);
    vms_replay_close(rp);

    /* per-entry pin namespace */
    char pc[24], pl[24];
    snprintf(pc, sizeof(pc), "e%d_vmcall_", pin_prefix);
    snprintf(pl, sizeof(pl), "e%d_vm_ld_", pin_prefix);
    for (int i = 0; i < Pe.n; i++) {
        sb_rename_tok(Pe.ops[i].expr, sizeof(Pe.ops[i].expr), "vmcall_", pc);
        sb_rename_tok(Pe.ops[i].expr, sizeof(Pe.ops[i].expr), "vm_ld_", pl);
        sb_rename_tok(Pe.ops[i].expr_a, sizeof(Pe.ops[i].expr_a), "vmcall_", pc);
        sb_rename_tok(Pe.ops[i].expr_a, sizeof(Pe.ops[i].expr_a), "vm_ld_", pl);
        sb_rename_tok(Pe.ops[i].expr_b, sizeof(Pe.ops[i].expr_b), "vmcall_", pc);
        sb_rename_tok(Pe.ops[i].expr_b, sizeof(Pe.ops[i].expr_b), "vm_ld_", pl);
    }

    fprintf(src, "\n/* ---- VM entry %s: %d instances, %d ops "
            "(pins e%d_*) ---- */\n\n",
            fn_name, (int)hst->count, Pe.n, pin_prefix);
    for (int c = 0; c < Pe.calls_n; c++)
        fprintf(src, "static u64 e%d_vmcall_%d(u64 rva) { (void)rva; "
                "return 0x%llXULL; }  /* target @RVA 0x%llX */\n",
                pin_prefix, c, (unsigned long long)Pe.calls[c].ret,
                (unsigned long long)(Pe.calls[c].target - Pe.image_base));
    for (int l = 0; l < Pe.lds_n; l++)
        fprintf(src, "static u64 e%d_vm_ld_%d(u64 rva) { (void)rva; "
                "return 0x%llXULL; }  /* addr @RVA 0x%llX */\n",
                pin_prefix, l, (unsigned long long)Pe.lds[l].val,
                (unsigned long long)(Pe.lds[l].addr - Pe.image_base));
    fprintf(src, "\n");

    static int seg_first_op[SBC_MAX_SEGS], seg_last_op[SBC_MAX_SEGS],
               seg_hi_inst[SBC_MAX_SEGS];
    {
        int cur = 0;
        seg_first_op[0] = 0;
        for (int i = 0; i < Pe.n && cur < SBC_MAX_SEGS - 1; i++) {
            Pe.ops[i].seg = cur;
            if (Pe.ops[i].op == SB_VMEXIT) {
                seg_last_op[cur] = i;
                seg_hi_inst[cur] = Pe.ops[i].inst;
                cur++;
                seg_first_op[cur] = i + 1;
            }
        }
        if (cur > 0 && seg_first_op[cur] < Pe.n) {
            seg_last_op[cur] = Pe.n - 1;
            seg_hi_inst[cur] = Pe.ops[Pe.n - 1].inst;
            Pe.seg_n = cur + 1;
        } else {
            if (cur == 0) {
                seg_last_op[0] = Pe.n - 1;
                seg_hi_inst[0] = Pe.ops[Pe.n - 1].inst;
            }
            Pe.seg_n = (cur == 0) ? 1 : cur;
        }
    }

    int listed = 0;
    for (int sg = 0; sg < Pe.seg_n && sg < SBC_MAX_SEGS; sg++) {
        if (seg_first_op[sg] > seg_last_op[sg] ||
            seg_first_op[sg] >= Pe.n) continue;
        char fn[64];
        snprintf(fn, sizeof(fn), "%s_%d", fn_name, sg);
        int sites = 0;
        sb_emit_segment(src, &Pe, seg_first_op, seg_last_op, seg_hi_inst,
                        sg, fn, NULL, 0, NULL, &sites);
        listed++;
    }
    for (int i = 0; i < Pe.assigns_n; i++)
        fprintf(exp_assigns, "v%d=%llu\n", Pe.assigns[i].slot,
                (unsigned long long)Pe.assigns[i].val);
    if (out_ops) *out_ops = Pe.n;
    if (out_segments) *out_segments = listed;
    return listed > 0;
}
