




























#include "vm_devirt.h"
#include "smtengine.h"
#include <stdarg.h>

#define PS_MAX_OPS   8192
#define PS_MAX_EXPR  256
#define PS_MAX_STR   64
#define PS_MAX_BLOCKS 512

typedef struct {
    int      op;
    int64_t  imm;
    int      reg;
    DWORD64  target_bc;
    DWORD64  src_bc;
    int      binop;
} PsOp;

enum {
    PO_NONE = 0, PO_PUSH_IMM, PO_PUSH_CTX, PO_POP_CTX, PO_BINOP,
    PO_LOAD8, PO_STORE64, PO_CMP, PO_BRANCH_NE, PO_BRANCH_LT,
    PO_BRANCH_JMP, PO_VCALL, PO_ADD_VSP, PO_EXIT
};

static int ps_layout(const char *pattern, const char **err)
{
    *err = NULL;
    if (!strcmp(pattern, "PUSH_IMM32")) return 4;
    if (!strcmp(pattern, "PUSH_CTX")) return 1;
    if (!strcmp(pattern, "POP_CTX")) return 1;
    if (!strncmp(pattern, "BINOP", 5)) return 0;
    if (!strcmp(pattern, "VM_LOAD8")) return 0;
    if (!strcmp(pattern, "VM_STORE64")) return 0;
    if (!strcmp(pattern, "VM_CMP")) return 0;
    if (!strcmp(pattern, "VM_BRANCH_NE")) return 4;
    if (!strcmp(pattern, "VM_BRANCH_LT")) return 4;
    if (!strcmp(pattern, "VM_BRANCH_JMP")) return 4;
    if (!strcmp(pattern, "VM_VCALL")) return 0;
    if (!strcmp(pattern, "ADD_VSP")) return 1;
    if (!strcmp(pattern, "VMEXIT")) return 0;
    *err = pattern;
    return -1;
}

static const char *ps_pattern_for(VmModel *m, VmsReplay *rp,
                                  VmSemanticsSet *sem, BYTE sel)
{
    if (!m->handler_table_va) return NULL;
    BYTE tb[4] = {0};
    if (!vms_replay_read(rp, m->handler_table_va + (DWORD64)sel * 4, tb, 4))
        return NULL;
    DWORD64 rva = (DWORD64)(tb[0] | (tb[1] << 8) | (tb[2] << 16) |
                            ((DWORD64)tb[3] << 24));
    DWORD64 va = rva + vms_replay_image_base(rp);
    for (int i = 0; i < sem->count; i++)
        if (sem->handler_rva[i] == va || sem->handler_rva[i] == rva)
            return sem->sem[i].pattern;
    return NULL;
}

static int ps_binop_sym(const char *pattern)
{
    if (strstr(pattern, "ADD")) return 0;
    if (strstr(pattern, "SUB")) return 1;
    if (strstr(pattern, "XOR")) return 2;
    if (strstr(pattern, "AND")) return 3;
    if (strstr(pattern, "OR"))  return 4;
    if (strstr(pattern, "MUL")) return 5;
    return 0;
}

static const char *g_binops[6] = { "+", "-", "^", "&", "|", "*" };

static int ps_anchor_find(const char *e, const int *seeded,
                          const DWORD64 *seeded_val, DWORD64 target,
                          int *slot)
{
    if (!e) return 0;
    for (const char *p = e; (p = strstr(p, "(v")) != NULL; p++) {
        int s;
        long long v;
        DWORD64 off;
        if (sscanf(p, "(v%d + %lld)", &s, &v) == 2)
            off = (DWORD64)v;
        else if (sscanf(p, "(v%d - %lld)", &s, &v) == 2)
            off = (DWORD64)(-v);
        else
            continue;
        if (seeded[s] && seeded_val[s] + off == target) {
            *slot = s;
            return 1;
        }
    }
    return 0;
}


static char *ps_str(const char *fmt, ...)
{
    char buf[192];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    return strdup(buf);
}

int vmp_run(VmRecorder *r, VmModel *m, VmSemanticsSet *sem, VmCfg *cfg,
            const char *out_dir, const char *pe_path,
            DWORD64 input_va, DWORD64 output_va,
            const BYTE *input_bytes, int input_len,
            VmPseudocode *out)
{
    (void)cfg;
    memset(out, 0, sizeof(*out));
    if (!m || !m->found) {
        snprintf(out->error, sizeof(out->error),
                 "no VM model — the emulation never reached a VM (%s)",
                 m ? m->reason : "null");
        vmp_write_json(out, NULL);
        return 0;
    }
    if (!sem || sem->matched < 3) {
        snprintf(out->error, sizeof(out->error),
                 "handler semantics missing (%d named patterns)",
                 sem ? sem->matched : 0);
        vmp_write_json(out, NULL);
        return 0;
    }

    VmsReplay *rp = vms_replay_open(r, pe_path);
    if (!rp) {
        snprintf(out->error, sizeof(out->error), "replay open failed");
        vmp_write_json(out, NULL);
        return 0;
    }
    DWORD64 image_base = vms_replay_image_base(rp);







    DWORD64 ctx_base = (m->ctx_reg >= 0) ? m->entry_regs[m->ctx_reg] : 0;
    DWORD64 first_land = 0;
    for (DWORD64 c = 0; c < r->ctrl_count; c++) {
        if (r->ctrl[c].kind == VMTR_CTRL_JMP_IND && r->ctrl[c].has_next) {
            first_land = r->ctrl[c].seq + 1;
            break;
        }
    }
    int seed_n = 0;
    int seed_slot[32];
    DWORD64 seed_val[32];
    int seeded[16];
    DWORD64 seeded_val[16];
    memset(seeded, 0, sizeof(seeded));
    for (DWORD64 w = 0;
         w < r->write_count && first_land && r->writes[w].seq < first_land;
         w++) {
        VmTrWrite *tw = &r->writes[w];
        if (tw->size != 8 || tw->partial || !ctx_base) continue;
        if (tw->addr >= ctx_base && tw->addr < ctx_base + 128) {
            int slot = (int)((tw->addr - ctx_base) / 8);
            if (seed_n < 32) {
                seed_slot[seed_n] = slot;
                seed_val[seed_n] = tw->value;
                seed_n++;
            }
            seeded[slot] = 1;
            seeded_val[slot] = tw->value;
        }
    }
    if (getenv("VMP_DEBUG6")) {
        for (int i = 0; i < seed_n; i++)
            printf("[ps-seed] v%d = 0x%llX\n", seed_slot[i],
                   (unsigned long long)seed_val[i]);
    }


    PsOp ops[PS_MAX_OPS];
    int ops_n = 0;
    DWORD64 visited[512];
    int visited_n = 0;
    DWORD64 work[64];
    int work_n = 0;
    DWORD64 bc0 = m->entry_vip - 1;
    work[work_n++ % 64] = bc0;

    while (work_n > 0 && ops_n < PS_MAX_OPS - 8) {
        DWORD64 bc = work[--work_n];
        int seen = 0;
        for (int i = 0; i < visited_n; i++)
            if (visited[i] == bc) { seen = 1; break; }
        if (seen || visited_n >= 512) continue;
        visited[visited_n++] = bc;

        DWORD64 p = bc;
        int stop = 0;
        while (!stop && ops_n < PS_MAX_OPS - 8) {
            BYTE sbuf[8] = {0};
            if (!vms_replay_read(rp, p, sbuf, 8)) {
                snprintf(out->error, sizeof(out->error),
                         "bytecode read failed @ RVA 0x%llX",
                         (unsigned long long)p);
                break;
            }
            BYTE sel = sbuf[0];
            const char *pat = ps_pattern_for(m, rp, sem, sel);
            if (getenv("VMP_DEBUG"))
                printf("[ps] bc=%llx sel=%02x -> pat=%s\n",
                       (unsigned long long)p, sel, pat ? pat : "(null)");
            if (!pat) {
                snprintf(out->error, sizeof(out->error),
                         "selector 0x%02X has no named pattern", sel);
                break;
            }
            const char *perr = NULL;
            int layout = ps_layout(pat, &perr);
            if (layout < 0) {
                snprintf(out->error, sizeof(out->error),
                         "pattern %s not decodable", pat);
                break;
            }
            DWORD64 src = p;
            p += 1;
            int64_t imm = 0;
            int ridx = -1;
            if (layout == 4) {
                imm = (int32_t)(DWORD)(sbuf[1] | (sbuf[2] << 8) |
                                       (sbuf[3] << 16) | ((DWORD)sbuf[4] << 24));
                p += 4;
            } else if (layout == 1) {
                ridx = sbuf[1];
                imm = sbuf[1];
                p += 1;
            }
            PsOp *o = &ops[ops_n++];
            memset(o, 0, sizeof(*o));
            o->imm = imm;
            o->reg = ridx;
            o->src_bc = src;

            if (!strcmp(pat, "PUSH_IMM32")) o->op = PO_PUSH_IMM;
            else if (!strcmp(pat, "PUSH_CTX")) o->op = PO_PUSH_CTX;
            else if (!strcmp(pat, "POP_CTX")) o->op = PO_POP_CTX;
            else if (!strncmp(pat, "BINOP", 5)) {
                o->op = PO_BINOP;
                o->binop = ps_binop_sym(pat);
            }
            else if (!strcmp(pat, "VM_LOAD8")) o->op = PO_LOAD8;
            else if (!strcmp(pat, "VM_STORE64")) o->op = PO_STORE64;
            else if (!strcmp(pat, "VM_CMP")) o->op = PO_CMP;
            else if (!strcmp(pat, "VM_VCALL")) o->op = PO_VCALL;
            else if (!strcmp(pat, "ADD_VSP")) o->op = PO_ADD_VSP;
            else if (!strcmp(pat, "VMEXIT")) { o->op = PO_EXIT; stop = 1; }
            else if (!strcmp(pat, "VM_BRANCH_NE") ||
                     !strcmp(pat, "VM_BRANCH_LT") ||
                     !strcmp(pat, "VM_BRANCH_JMP")) {
                o->op = !strcmp(pat, "VM_BRANCH_NE") ? PO_BRANCH_NE :
                        !strcmp(pat, "VM_BRANCH_LT") ? PO_BRANCH_LT :
                                                        PO_BRANCH_JMP;

                o->target_bc = vms_replay_image_base(rp) + (DWORD64)imm;
                if (o->op != PO_BRANCH_JMP)
                    work[work_n++ % 64] = p;
                work[work_n++ % 64] = o->target_bc;
                stop = 1;
            } else {
                o->op = PO_NONE;
            }
        }
    }
    if (getenv("VMP_DEBUG4")) {
        for (int i = 0; i < ops_n; i++)
            printf("[ps-op] %d src=%llx op=%d imm=%llx reg=%d tgt=%llx\n",
                   i, (unsigned long long)ops[i].src_bc, ops[i].op,
                   (unsigned long long)ops[i].imm, ops[i].reg,
                   (unsigned long long)ops[i].target_bc);
    }



    {
        int seen_n = 0;
        static DWORD64 seen_bc[PS_MAX_OPS];
        int w = 0;
        for (int i = 0; i < ops_n; i++) {
            int dup = 0;
            for (int k = 0; k < seen_n; k++)
                if (seen_bc[k] == ops[i].src_bc) { dup = 1; break; }
            if (!dup && seen_n < PS_MAX_OPS) {
                seen_bc[seen_n++] = ops[i].src_bc;
                ops[w++] = ops[i];
            }
        }
        ops_n = w;
        for (int i = 1; i < ops_n; i++) {
            PsOp key = ops[i];
            int j = i - 1;
            while (j >= 0 && ops[j].src_bc > key.src_bc) {
                ops[j + 1] = ops[j];
                j--;
            }
            ops[j + 1] = key;
        }
    }
    out->pseudo_ops = ops_n;
    if (ops_n < 4) {
        vms_replay_close(rp);
        if (!out->error[0])
            snprintf(out->error, sizeof(out->error),
                     "bytecode decode produced %d ops", ops_n);
        vmp_write_json(out, NULL);
        return 0;
    }


    int block_of[PS_MAX_OPS];
    int block_start[PS_MAX_BLOCKS];
    int block_end[PS_MAX_BLOCKS];
    int block_next[PS_MAX_BLOCKS][2];
    int nb = 0;
    for (int i = 0; i < ops_n; i++) block_of[i] = -1;

    int is_leader[PS_MAX_OPS];
    memset(is_leader, 0, sizeof(is_leader));
    is_leader[0] = 1;
    for (int i = 0; i < ops_n; i++) {
        if (ops[i].op == PO_BRANCH_NE || ops[i].op == PO_BRANCH_LT ||
            ops[i].op == PO_BRANCH_JMP) {
            for (int j = 0; j < ops_n; j++)
                if (ops[j].src_bc == ops[i].target_bc) { is_leader[j] = 1; break; }
            if (i + 1 < ops_n) is_leader[i + 1] = 1;
        }
    }
    for (int i = 0; i < ops_n; i++)
        if (is_leader[i]) {
            if (nb >= PS_MAX_BLOCKS) break;
            block_start[nb] = i;
            int j = i + 1;
            while (j < ops_n && !is_leader[j]) j++;
            block_end[nb] = j;
            nb++;
        }
    for (int i = 0; i < ops_n; i++)
        for (int b = 0; b < nb; b++)
            if (i >= block_start[b] && i < block_end[b]) { block_of[i] = b; break; }

    for (int b = 0; b < nb; b++) {
        int last = block_end[b] - 1;
        block_next[b][0] = -1;
        block_next[b][1] = -1;
        if (last < 0) continue;
        PsOp *lo = &ops[last];
        if (lo->op == PO_BRANCH_NE || lo->op == PO_BRANCH_LT ||
            lo->op == PO_BRANCH_JMP) {
            for (int j = 0; j < ops_n; j++)
                if (ops[j].src_bc == lo->target_bc) {
                    block_next[b][1] = block_of[j];
                    break;
                }
            if (lo->op != PO_BRANCH_JMP && last + 1 < ops_n)
                block_next[b][0] = block_of[last + 1];
        } else if (last + 1 < ops_n) {
            block_next[b][0] = block_of[last + 1];
        }
    }

    if (getenv("VMP_DEBUG5")) {
        printf("[ps-blk] nb=%d\n", nb);
        for (int b2 = 0; b2 < nb; b2++)
            printf("[ps-blk] %d: ops[%d..%d] src=%llx..%llx ft=%d t=%d\n",
                   b2, block_start[b2], block_end[b2] - 1,
                   (unsigned long long)ops[block_start[b2]].src_bc,
                   (unsigned long long)ops[block_end[b2] - 1].src_bc,
                   block_next[b2][0], block_next[b2][1]);
    }

    int loop_header[PS_MAX_BLOCKS];
    int loop_of_block[PS_MAX_BLOCKS];
    memset(loop_header, 0, sizeof(loop_header));
    for (int b = 0; b < nb; b++) loop_of_block[b] = -1;
    for (int b = 0; b < nb; b++) {
        int t = block_next[b][1] >= 0 ? block_next[b][1] : block_next[b][0];
        if (t >= 0 && t <= b) {
            loop_header[t] = 1;
            for (int k = t; k <= b; k++) loop_of_block[k] = t;
        }
    }


    char path_src[MAX_PATH];
    snprintf(path_src, sizeof(path_src),
             VMP_PATH_FMT "devirtualized_pseudocode.c", out_dir);
    snprintf(out->path_source, sizeof(out->path_source), "%s", path_src);
    FILE *f = fopen(path_src, "w");
    if (!f) {
        vms_replay_close(rp);
        snprintf(out->error, sizeof(out->error), "cannot write %s", path_src);
        return 0;
    }
    fprintf(f, "/*\n * devirtualized pseudocode — recovered by vmpdevirt from the\n");
    fprintf(f, " * emulated VM (handler table RVA 0x%X, %d handlers, %d pseudo-ops)\n",
            m->handler_table_rva, m->handler_count, ops_n);
    fprintf(f, " * model: vip=%s vsp=%s ctx=%s base=%s\n",
            vdec_reg_name(m->vip_reg),
            m->vsp_reg >= 0 ? vdec_reg_name(m->vsp_reg) : "-",
            m->ctx_reg >= 0 ? vdec_reg_name(m->ctx_reg) : "-",
            m->base_reg >= 0 ? vdec_reg_name(m->base_reg) : "-");
    fprintf(f, " * semantics: %d named handler patterns from the symbolic pass\n",
            sem->matched);
    fprintf(f, " * validation: compiled + executed + step-compared with the\n");
    fprintf(f, " *   original VM run (pseudocode_validation.json)\n");
    fprintf(f, " */\n");
    fprintf(f, "typedef unsigned char u8;\ntypedef unsigned long long u64;\n\n");
    fprintf(f, "#ifdef VM_VALIDATE\n#include <stdio.h>\n#endif\n");
    fprintf(f, "#ifdef VM_VALIDATE\n#define VTRACE(n,v) printf(\"%%s=%%llu\\n\", n, (unsigned long long)(v))\n");
    fprintf(f, "#else\n#define VTRACE(n,v) ((void)0)\n#endif\n\n");
    fprintf(f, "extern void sub_native(void);   /* VM_VCALL native target */\n\n");
    fprintf(f, "u64 devirt_run(const u8 *input, u64 *out) {\n");
    fprintf(f, "    const u8 *input_base = input;\n");
    fprintf(f, "    u64 *out_base = out;\n");

    int used[16];
    memset(used, 0, sizeof(used));
    for (int i = 0; i < ops_n; i++)
        if (ops[i].op == PO_POP_CTX || ops[i].op == PO_PUSH_CTX)
            if (ops[i].reg >= 0 && ops[i].reg < 16) used[ops[i].reg] = 1;
    for (int g = 0; g < 16; g++)
        if (seeded[g]) used[g] = 1;
    int reassigned[16];
    memset(reassigned, 0, sizeof(reassigned));
    for (int i = 0; i < ops_n; i++)
        if (ops[i].op == PO_POP_CTX && ops[i].reg >= 0 && ops[i].reg < 16)
            reassigned[ops[i].reg] = 1;
    for (int g = 0; g < 16; g++)
        if (used[g])
            fprintf(f, "    u64 v%d = %lluULL;\n", g,
                    (unsigned long long)(seeded[g] ? seeded_val[g] : 0));
    fprintf(f, "\n");
    for (int i = 0; i < seed_n; i++)
        fprintf(f, "    v%d = %lluULL; VTRACE(\"v%d\", v%d);\n",
                seed_slot[i], (unsigned long long)seed_val[i],
                seed_slot[i], seed_slot[i]);
    fprintf(f, "\n");


    int emitted[PS_MAX_BLOCKS];
    memset(emitted, 0, sizeof(emitted));
    char cmp_a[96], cmp_b[96];
    cmp_a[0] = cmp_b[0] = 0;
    out->named_vars = 0;
    for (int g = 0; g < 16; g++) if (used[g]) out->named_vars++;

    const char *stk[PS_MAX_EXPR];
    int stk_n = 0;


    #define EMIT_BODY(bb) do { \
        for (int mk = block_start[bb]; mk < block_end[bb]; mk++) { \
            PsOp *o = &ops[mk]; \
            if (getenv("VMP_DEBUG7")) \
                printf("[ps-emit] bb=%d mk=%d src=%llx op=%d imm=%llx reg=%d stk_n=%d\n",\
                       bb, mk, (unsigned long long)o->src_bc, o->op,\
                       (unsigned long long)o->imm, o->reg, stk_n);\
            switch (o->op) { \
            case PO_PUSH_IMM: { \
                char *e = ((DWORD64)o->imm == input_va) \
                    ? ps_str("input_base") \
                    : (((DWORD64)o->imm == output_va) ? ps_str("out_base") \
                       : ps_str("%lld", (long long)o->imm)); \
                if (stk_n < PS_MAX_EXPR) stk[stk_n++] = e; \
                break; \
            } \
            case PO_PUSH_CTX: { \
                if (stk_n < PS_MAX_EXPR) stk[stk_n++] = ps_str("v%d", o->reg); \
                break; \
            } \
            case PO_POP_CTX: { \
                if (stk_n > 0) { \
                    const char *e2 = stk[--stk_n]; \
                    fprintf(f, "    v%d = (u64)(%s); VTRACE(\"v%d\", v%d);\n", \
                            o->reg, e2, o->reg, o->reg); \
                    free((void *)e2); \
                } \
                break; \
            } \
            case PO_BINOP: { \
                if (stk_n >= 2) { \
                    const char *b2 = stk[--stk_n]; \
                    const char *a2 = stk[--stk_n]; \
                    char *e = ps_str("(%s %s %s)", a2, g_binops[o->binop], b2); \
                    free((void *)a2); free((void *)b2); \
                    if (stk_n < PS_MAX_EXPR) stk[stk_n++] = e; \
                } \
                break; \
            } \
            case PO_LOAD8: { \
                if (stk_n >= 1) { \
                    const char *a2 = stk[--stk_n]; \
                    int a_slot; \
                    char *e; \
                    if (input_va && ps_anchor_find(a2, seeded, seeded_val, \
                                                  input_va, &a_slot) && \
                        !reassigned[a_slot]) \
                        e = ps_str("*(const u8*)(input_base + ((%s) - %lluULL))", \
                                   a2, (unsigned long long)input_va); \
                    else if (output_va && ps_anchor_find(a2, seeded, \
                                                        seeded_val, \
                                                        output_va, \
                                                        &a_slot) && \
                             !reassigned[a_slot]) \
                        e = ps_str("*(const u8*)((const u8*)out_base + ((%s) - %lluULL))", \
                                   a2, (unsigned long long)output_va); \
                    else \
                        e = ps_str("*(const u8*)(%s)", a2); \
                    free((void *)a2); \
                    if (stk_n < PS_MAX_EXPR) stk[stk_n++] = e; \
                } \
                break; \
            } \
            case PO_STORE64: { \
                if (stk_n >= 2) { \
                    const char *val = stk[--stk_n]; \
                    const char *ad = stk[--stk_n]; \
                    int s_slot; \
                    if (strcmp(ad, "out_base") == 0) { \
                        fprintf(f, "    *out_base = (u64)(%s); VTRACE(\"out\", *out_base);\n", val); \
                    } else if (output_va && \
                               ps_anchor_find(ad, seeded, seeded_val, \
                                             output_va, &s_slot) && \
                               !reassigned[s_slot]) { \
                        fprintf(f, "    *(u64*)((unsigned char*)out_base + ((%s) - %lluULL)) = (u64)(%s);\n", \
                                ad, (unsigned long long)output_va, val); \
                        fprintf(f, "    VTRACE(\"out\", (u64)(%s));\n", val); \
                    } else if (input_va && \
                               ps_anchor_find(ad, seeded, seeded_val, \
                                             input_va, &s_slot) && \
                               !reassigned[s_slot]) { \
                        fprintf(f, "    *(u64*)((unsigned char*)input_base + ((%s) - %lluULL)) = (u64)(%s);\n", \
                                ad, (unsigned long long)input_va, val); \
                    } else { \
                        fprintf(f, "    *(u64*)(%s) = (u64)(%s);\n", ad, val); \
                    } \
                    free((void *)val); free((void *)ad); \
                } \
                break; \
            } \
            case PO_CMP: { \
                if (stk_n >= 2) { \
                    const char *b3 = stk[--stk_n]; \
                    const char *a3 = stk[--stk_n]; \
                    snprintf(cmp_a, sizeof(cmp_a), "%s", a3); \
                    snprintf(cmp_b, sizeof(cmp_b), "%s", b3); \
                    free((void *)a3); free((void *)b3); \
                } \
                break; \
            } \
            case PO_VCALL: { \
                fprintf(f, "    sub_native();\n"); \
                out->has_call = 1; \
                break; \
            } \
            case PO_ADD_VSP: break; \
            case PO_EXIT: { \
                fprintf(f, "    return %s;\n", \
                        (stk_n > 0) ? stk[stk_n - 1] : "0"); \
                break; \
            } \
            default: break; \
            } \
        } \
    } while (0)


    #define COND_NE() ps_str("(%s) != (%s)", cmp_a, cmp_b)
    #define COND_LT() ps_str("((long long)(%s) < (long long)(%s))", cmp_a, cmp_b)

    int b = 0;
    int guard = 0;
    while (b >= 0 && b < nb && guard++ < 4 * nb) {
        if (getenv("VMP_DEBUG3"))
            printf("[ps-walk] b=%d nb=%d hdr=%d last_op=%d t=%d ft=%d "
                   "cmp_a=%s emitted=%d\n",
                   b, nb, loop_header[b],
                   ops[block_end[b] - 1].op,
                   block_next[b][1], block_next[b][0],
                   cmp_a[0] ? cmp_a : "(none)", emitted[b]);
        if (emitted[b]) { b++; continue; }
        emitted[b] = 1;
        int last = block_end[b] - 1;
        PsOp *lo = (last >= 0) ? &ops[last] : NULL;
        int t = block_next[b][1];
        int ft = block_next[b][0];

        if (loop_header[b] && lo &&
            (lo->op == PO_BRANCH_NE || lo->op == PO_BRANCH_LT)) {


            EMIT_BODY(b);
            char *cond = (lo->op == PO_BRANCH_NE) ? COND_NE() : COND_LT();
            fprintf(f, "    while (%s) {\n", cond);
            free(cond);
            cmp_a[0] = cmp_b[0] = 0;
            out->has_loop = 1;
            int k = t;
            int g2 = 0;
            while (k >= 0 && k < nb && g2++ < nb) {
                if (!emitted[k]) {
                    emitted[k] = 1;
                    EMIT_BODY(k);
                }
                int lastk = block_end[k] - 1;
                if (ops[lastk].op == PO_BRANCH_JMP &&
                    (block_next[k][1] == b || block_next[k][0] == b))
                    break;
                k = block_next[k][0] >= 0 ? block_next[k][0] : block_next[k][1];
            }
            fprintf(f, "    }\n");
            b = ft >= 0 ? ft : b + 1;
            continue;
        }
        if (lo && lo->op == PO_BRANCH_JMP && t >= 0 && t <= b) {
            fprintf(f, "    goto L_%llX;\n",
                    (unsigned long long)ops[t].src_bc);
            b++;
            continue;
        }
        if (lo && (lo->op == PO_BRANCH_NE || lo->op == PO_BRANCH_LT) &&
            t >= 0 && t > b && ft >= 0) {


            EMIT_BODY(b);
            if (!cmp_a[0]) {

                fprintf(f, "    goto L_%llX;   /* unstructured branch */\n",
                        (unsigned long long)ops[t >= 0 ? block_start[t] : 0].src_bc);
                b = nb;
                continue;
            }
            char *cond = (lo->op == PO_BRANCH_NE) ? COND_NE() : COND_LT();
            fprintf(f, "    if (%s) {\n", cond);
            free(cond);
            cmp_a[0] = cmp_b[0] = 0;
            out->has_if_else = 1;
            int save_ft = ft;




            int shared = -1;
            {
                int k2 = save_ft, g5 = 0;
                while (k2 >= 0 && k2 < nb && g5++ < nb) {
                    int lastk2 = block_end[k2] - 1;
                    if (ops[lastk2].op == PO_BRANCH_JMP ||
                        ops[lastk2].op == PO_EXIT)
                        break;
                    k2 = block_next[k2][0] >= 0 ? block_next[k2][0]
                                                : block_next[k2][1];
                }
                if (k2 >= 0 && k2 < nb &&
                    ops[block_end[k2] - 1].op == PO_BRANCH_JMP) {
                    DWORD64 tb = ops[block_end[k2] - 1].target_bc;
                    for (int j = 0; j < nb; j++)
                        if (ops[block_start[j]].src_bc == tb) {
                            shared = j;
                            break;
                        }
                }
            }
            int k = t;
            int g3 = 0;
            while (k >= 0 && k < nb && g3++ < nb) {
                if (k == shared)
                    break;
                if (!emitted[k]) {
                    emitted[k] = 1;
                    EMIT_BODY(k);
                }
                int lastk = block_end[k] - 1;
                if (ops[lastk].op == PO_BRANCH_JMP || ops[lastk].op == PO_EXIT)
                    break;
                int nk = block_next[k][0] >= 0 ? block_next[k][0] : block_next[k][1];
                if (nk == save_ft) break;
                k = nk;
            }
            fprintf(f, "    } else {\n");
            k = save_ft;
            int g4 = 0;
            while (k >= 0 && k < nb && g4++ < nb) {
                if (!emitted[k]) {
                    emitted[k] = 1;
                    EMIT_BODY(k);
                }
                int lastk = block_end[k] - 1;
                if (ops[lastk].op == PO_BRANCH_JMP || ops[lastk].op == PO_EXIT)
                    break;
                k = block_next[k][0] >= 0 ? block_next[k][0] : block_next[k][1];
            }
            fprintf(f, "    }\n");
            if (shared >= 0) {
                int k3 = shared, g6 = 0;
                while (k3 >= 0 && k3 < nb && g6++ < nb) {
                    if (!emitted[k3]) {
                        emitted[k3] = 1;
                        EMIT_BODY(k3);
                    }
                    int lastk3 = block_end[k3] - 1;
                    if (ops[lastk3].op == PO_EXIT ||
                        ops[lastk3].op == PO_BRANCH_JMP)
                        break;
                    k3 = block_next[k3][0] >= 0 ? block_next[k3][0]
                                                : block_next[k3][1];
                }
            }
            b = nb;
            continue;
        }
        if (lo && lo->op == PO_BRANCH_JMP && t > b) {
            EMIT_BODY(b);
            b = t;
            continue;
        }
        EMIT_BODY(b);
        b = (ft >= 0) ? ft : b + 1;
    }


    for (int k = 0; k < nb; k++) {
        if (!emitted[k]) {
            emitted[k] = 1;
            fprintf(f, "L_%llX: ;\n", (unsigned long long)ops[block_start[k]].src_bc);
            EMIT_BODY(k);
        }
    }
    fprintf(f, "    return 0;\n}\n");
    fclose(f);


    char path_val[MAX_PATH], path_bin[MAX_PATH];
    snprintf(path_val, sizeof(path_val),
             VMP_PATH_FMT "pseudocode_validate_main.c", out_dir);
    snprintf(path_bin, sizeof(path_bin),
             VMP_PATH_FMT "pseudocode_validated", out_dir);
    FILE *vf = fopen(path_val, "w");
    if (vf) {
        fprintf(vf, "#include <stdio.h>\n#include <stdlib.h>\n");
        fprintf(vf, "#define VM_VALIDATE\n");
        fprintf(vf, "#include \"%s\"\n", out->path_source);
        fprintf(vf, "static unsigned long g_calls = 0;\n");
        fprintf(vf, "void sub_native(void) { g_calls++; }\n");
        fprintf(vf, "int main(int argc, char **argv) {\n");
        fprintf(vf, "    (void)argc; (void)argv;\n");
        fprintf(vf, "    u8 input[16];\n");
        if (input_bytes && input_len > 0) {
            fprintf(vf, "    static const u8 in_data[16] = {");
            for (int i = 0; i < input_len && i < 16; i++)
                fprintf(vf, "%s0x%02X", i ? ", " : "", input_bytes[i]);
            fprintf(vf, "};\n");
        } else {
            fprintf(vf, "    static const u8 in_data[16] = {0};\n");
        }
        fprintf(vf, "    for (int i = 0; i < 16; i++) input[i] = in_data[i];\n");
        fprintf(vf, "    u64 out = 0;\n");
        fprintf(vf, "    u64 r = devirt_run(input, &out);\n");
        fprintf(vf, "    printf(\"FINAL %%llu CALLS %%lu\\n\",\n");
        fprintf(vf, "           (unsigned long long)r, g_calls);\n");
        fprintf(vf, "    return 0;\n}\n");
        fclose(vf);
    }





    DWORD64 expected_out = 0;
    int expected_out_store = 0;
    int expected_assigns = 0;
    {
        char exp_path[MAX_PATH];
        snprintf(exp_path, sizeof(exp_path),
                 VMP_PATH_FMT "pseudocode_expected_assigns.txt", out_dir);
        FILE *ef = fopen(exp_path, "w");
        if (ef) {
            for (DWORD64 w = 0; w < r->write_count; w++) {
                VmTrWrite *tw = &r->writes[w];
                if (tw->size != 8 || tw->partial || !ctx_base) continue;
                if (tw->addr >= ctx_base && tw->addr < ctx_base + 128) {
                    int slot = (int)((tw->addr - ctx_base) / 8);
                    fprintf(ef, "v%d=%llu\n", slot,
                            (unsigned long long)tw->value);
                    expected_assigns++;
                }
                if (output_va && tw->addr == output_va) {
                    expected_out = tw->value;
                    expected_out_store = 1;
                }
            }
            fclose(ef);
        }
    }

    char cmd[640];
#ifdef _WIN32
    out->validation_compiled = 0;
    out->validation_ran = 0;
    snprintf(out->verdict, sizeof(out->verdict),
             "source generated; compile validation skipped (no cc)");
    vms_replay_close(rp);
    out->generated = 1;
    vmp_write_json(out, NULL);
    return 1;
#else
    snprintf(cmd, sizeof(cmd),
             "gcc -O0 -fwrapv -o \"%s\" \"%s\" 2> \"%s/pseudocode_gcc.log\"",
             path_bin, path_val, out_dir);
    int rc = system(cmd);
    out->validation_compiled = (rc == 0);
    if (rc != 0) {
        vms_replay_close(rp);
        snprintf(out->error, sizeof(out->error),
                 "pseudocode did not compile (see pseudocode_gcc.log)");
        snprintf(out->verdict, sizeof(out->verdict), "compile-failed");
        vmp_write_json(out, NULL);
        return 0;
    }
    snprintf(cmd, sizeof(cmd), "\"%s\" > \"%s/pseudocode_run.log\" 2>&1",
             path_bin, out_dir);
    rc = system(cmd);
    out->validation_ran = (rc == 0);
#endif




    int mism = 0;
    DWORD64 got_final = 0;
    unsigned long got_calls = 0;
    int got_out_stores = 0;
    DWORD64 got_out_last = 0;
    static char got_nm[4096][32];
    static unsigned long long got_v[4096];
    int got_assigns = 0;
    {
        char lp[MAX_PATH];
        snprintf(lp, sizeof(lp), VMP_PATH_FMT "pseudocode_run.log", out_dir);
        FILE *lf = fopen(lp, "r");
        if (lf) {
            char line[256];
            while (fgets(line, sizeof(line), lf)) {
                char nm[32];
                unsigned long long v;
                if (sscanf(line, "%31[^=]=%llu", nm, &v) == 2) {
                    if (!strcmp(nm, "out")) {
                        got_out_stores++;
                        got_out_last = v;
                    } else if (got_assigns < 4096) {
                        snprintf(got_nm[got_assigns], 32, "%s", nm);
                        got_v[got_assigns] = v;
                        got_assigns++;
                    }
                }
                else if (strncmp(line, "FINAL", 5) == 0)
                    sscanf(line, "FINAL %llu CALLS %lu", &got_final, &got_calls);
            }
            fclose(lf);
        }
    }
    static char exp_nm[4096][32];
    static unsigned long long exp_v[4096];
    int exp_n = 0;
    {
        char lp2[MAX_PATH];
        snprintf(lp2, sizeof(lp2),
                 VMP_PATH_FMT "pseudocode_expected_assigns.txt", out_dir);
        FILE *lf = fopen(lp2, "r");
        if (lf) {
            char line[256];
            while (fgets(line, sizeof(line), lf) && exp_n < 4096) {
                char nm[32];
                unsigned long long v;
                if (sscanf(line, "%31[^=]=%llu", nm, &v) == 2) {
                    snprintf(exp_nm[exp_n], 32, "%s", nm);
                    exp_v[exp_n] = v;
                    exp_n++;
                }
            }
            fclose(lf);
        }
    }
    {
        char dp2[MAX_PATH];
        snprintf(dp2, sizeof(dp2), VMP_PATH_FMT "pseudocode_diff.txt", out_dir);
        FILE *df = fopen(dp2, "w");
        int nmax = exp_n > got_assigns ? exp_n : got_assigns;
        for (int i = 0; i < nmax; i++) {
            const char *en = i < exp_n ? exp_nm[i] : "(missing)";
            const char *gn = i < got_assigns ? got_nm[i] : "(missing)";
            unsigned long long ev = i < exp_n ? exp_v[i] : 0;
            unsigned long long gv = i < got_assigns ? got_v[i] : 0;
            if (strcmp(en, gn) || ev != gv) {
                mism++;
                if (df)
                    fprintf(df, "step %d: MISMATCH expected %s=%llu "
                            "got %s=%llu\n", i, en, ev, gn, gv);
            } else if (df) {
                fprintf(df, "step %d: ok %s=%llu\n", i, en, ev);
            }
        }
        if (df) fclose(df);
    }


    if (expected_out_store) {
        if (!got_out_stores || got_out_last != expected_out) mism++;
    } else if (output_va && got_out_stores) {
        mism++;
    }
    if (!out->validation_ran) mism++;
    if (getenv("VMP_DEBUGV"))
        printf("[ps-val] exp_n=%d got=%d out_store=%d out_val=%llu "
               "got_out=%d got_last=%llu ran=%d mism=%d\n",
               exp_n, got_assigns, expected_out_store,
               (unsigned long long)expected_out, got_out_stores,
               (unsigned long long)got_out_last,
               out->validation_ran, mism);
    out->states_compared = (DWORD64)(exp_n > got_assigns ? exp_n : got_assigns);
    out->mismatches = (DWORD64)mism;
    snprintf(out->verdict, sizeof(out->verdict),
             mism == 0 ? "semantically equivalent (step assignments + result)"
                       : "mismatches present");
    vms_replay_close(rp);
    out->generated = 1;
    vmp_write_json(out, NULL);
    return mism == 0;
}

int vmp_write_json(const VmPseudocode *p, const char *path)
{
    FILE *f = fopen(path ? path : "pseudocode_validation.json", "w");
    if (!f) return 0;
    fprintf(f, "{\n");
    fprintf(f, "  \"generated\": %s,\n", p && p->generated ? "true" : "false");
    if (p) {
        fprintf(f, "  \"source\": \"");
        vj_escape(f, p->path_source);
        fprintf(f, "\",\n");
        fprintf(f, "  \"degraded\": %s,\n", p->degraded ? "true" : "false");
        fprintf(f, "  \"validation_compiled\": %s,\n",
                p->validation_compiled ? "true" : "false");
        fprintf(f, "  \"validation_ran\": %s,\n",
                p->validation_ran ? "true" : "false");
        fprintf(f, "  \"states_compared\": %llu,\n",
                (unsigned long long)p->states_compared);
        fprintf(f, "  \"mismatches\": %llu,\n",
                (unsigned long long)p->mismatches);
        fprintf(f, "  \"has_loop\": %s,\n", p->has_loop ? "true" : "false");
        fprintf(f, "  \"has_if_else\": %s,\n", p->has_if_else ? "true" : "false");
        fprintf(f, "  \"has_call\": %s,\n", p->has_call ? "true" : "false");
        fprintf(f, "  \"named_vars\": %d,\n", p->named_vars);
        fprintf(f, "  \"pseudo_ops\": %d,\n", p->pseudo_ops);
        fprintf(f, "  \"handlers_listed\": %d,\n", p->handlers_listed);
        fprintf(f, "  \"instances_listed\": %d,\n", p->instances_listed);
        fprintf(f, "  \"unknown_handlers\": %d,\n", p->unknown_handlers);
        fprintf(f, "  \"branches_structural\": %d,\n", p->branches_structural);
        fprintf(f, "  \"branches_comment\": %d,\n", p->branches_comment);
        fprintf(f, "  \"conditions_proven\": %d,\n", p->conds_proven);
        fprintf(f, "  \"conditions_pinned\": %d,\n", p->conds_pinned);
        fprintf(f, "  \"forks_merged\": %d,\n", p->forks_merged);
        fprintf(f, "  \"forks_validated\": %d,\n", p->forks_validated);
        fprintf(f, "  \"fork_states_compared\": %llu,\n",
                (unsigned long long)p->fork_states_compared);
        fprintf(f, "  \"entries_generated\": %d,\n", p->entries_generated);
        fprintf(f, "  \"entries_validated\": %d,\n", p->entries_validated);
        fprintf(f, "  \"entry_states_compared\": %llu,\n",
                (unsigned long long)p->entry_states_compared);
        fprintf(f, "  \"verdict\": \"");
        vj_escape(f, p->verdict);
        fprintf(f, "\",\n");
        fprintf(f, "  \"error\": ");
        if (p->error[0]) {
            fprintf(f, "\"");
            vj_escape(f, p->error);
            fprintf(f, "\"\n");
        } else {
            fprintf(f, "null\n");
        }
    }
    fprintf(f, "}\n");
    fclose(f);
    return 1;
}

/* ---------------------------------------------------------------------------
 * Degraded pseudocode recovery (partial, not validated).
 *
 * Used when full bytecode-driven pseudocode is impossible — for the
 * stack-carried polymorphic dispatch of VMProtect 3.x ultra there is no
 * selector table and no linearly readable bytecode stream: the "bytecode"
 * lives on the VM stack and each handler's opcode bytes are pushed/popped
 * dynamically. What CAN be recovered today is written out here as a
 * per-handler listing for manual reversing:
 *   - the VM model (dispatch kind, VIP/VSP, entry),
 *   - per-handler trace semantics (pattern, class, effects) with instance
 *     counts, ordered by hotness,
 *   - the execution order of the first instances with per-instance effects,
 *   - proven branch conditions from the branch inventory,
 *   - the rolling-key transforms,
 *   - the hottest CFG edges.
 * The file is intentionally valid C (body inside #if 0) so it opens in any
 * editor/IDE; it is NOT compilable program logic and is NOT validated
 * against the emulation.
 * ------------------------------------------------------------------------- */
static const VmSemantics *psd_sem_for(VmSemanticsSet *sem, DWORD64 rva)
{
    if (!sem) return NULL;
    for (int i = 0; i < sem->count; i++)
        if (sem->handler_rva[i] == rva) return &sem->sem[i];
    return NULL;
}

int vmp_run_degraded(VmRecorder *r, VmModel *m, VmSemanticsSet *sem,
                     VmHandlerStats *h, VmBranchInventory *br, VmCfg *cfg,
                     const char *out_dir, const char *pe_path,
                     VmPseudocode *out)
{
    memset(out, 0, sizeof(*out));
    if (!m || !m->found || !h || !h->count) {
        snprintf(out->error, sizeof(out->error),
                 "degraded listing needs a VM model and handler stats");
        return 0;
    }
    char path[MAX_PATH];
    snprintf(path, sizeof(path), "%s/devirtualized_pseudocode_partial.c",
             out_dir ? out_dir : ".");
    FILE *f = fopen(path, "w");
    if (!f) {
        snprintf(out->error, sizeof(out->error), "cannot write %s", path);
        return 0;
    }

    fprintf(f, "/* devirtualized_pseudocode_partial.c\n");
    fprintf(f, " * DEGRADED PARTIAL LISTING - NOT VALIDATED.\n");
    fprintf(f, " * Target: %s\n", pe_path ? pe_path : "?");
    fprintf(f, " *\n");
    fprintf(f, " * Full bytecode-driven pseudocode is not available for this VM:\n");
    if (m->vm_poly)
        fprintf(f, " *   the dispatch is stack-carried/polymorphic (no handler table,\n"
                   " *   no static VIP: the next handler address is decrypted in-block\n"
                   " *   and carried in a random register), so the bytecode cannot be\n"
                   " *   read linearly yet.\n");
    else
        fprintf(f, " *   the bytecode stream could not be decoded linearly.\n");
    fprintf(f, " * Everything below is reconstructed from the recorded execution\n");
    fprintf(f, " * (trace-based semantics) - use it as a reversing map, not as a\n");
    fprintf(f, " * verified program.\n");
    fprintf(f, " */\n\n");
    fprintf(f, "#if 0\n");
    fprintf(f, "/* ================= 1. VM model =================\n");
    fprintf(f, " * dispatch kind : %s\n", m->dispatch_kind);
    fprintf(f, " * VIP           : %s\n", vdec_reg_name(m->vip_reg));
    fprintf(f, " * VSP           : %s\n",
            m->vsp_reg >= 0 ? vdec_reg_name(m->vsp_reg) : "(stack)");
    if (m->vm_poly) {
        fprintf(f, " * VM stack base  : 0x%llX\n",
                (unsigned long long)m->vm_stack_base);
        if (m->vm_ctx_base)
            fprintf(f, " * reg-file base  : 0x%llX (%d slots)\n",
                    (unsigned long long)m->vm_ctx_base, m->vm_ctx_slots);
    }
    fprintf(f, " * handlers seen : %d unique / %llu instances\n",
            h->agg_count, (unsigned long long)h->count);
    fprintf(f, " */\n\n");

    /* ---- 2. per-handler semantics, hotness order ---- */
    {
        int order[1024];
        int n = h->agg_count < 1024 ? h->agg_count : 1024;
        for (int i = 0; i < n; i++) order[i] = i;
        for (int i = 1; i < n; i++) {          /* simple insertion sort desc */
            int key = order[i], j = i - 1;
            while (j >= 0 && h->agg[order[j]].instances < h->agg[key].instances) {
                order[j + 1] = order[j];
                j--;
            }
            order[j + 1] = key;
        }
        fprintf(f, "/* ================= 2. handler semantics"
                   " (by instance count) ================= */\n\n");
        int listed = 0, unknown = 0;
        for (int i = 0; i < n; i++) {
            int a = order[i];
            DWORD64 rva = h->agg[a].handler_rva;
            const VmSemantics *s = psd_sem_for(sem, rva);
            fprintf(f, "/* ---- handler RVA 0x%llX : %d instances ---- */\n",
                    (unsigned long long)rva, h->agg[a].instances);
            if (s && s->matched) {
                fprintf(f, "/*   pattern : %s  (%s)\n",
                        s->pattern, s->class_name);
                fprintf(f, " *   vip %d / vsp %d / imm %lld (0x%llX) / size %d\n",
                        s->vip_delta, s->vsp_delta, (long long)s->imm,
                        (unsigned long long)s->imm, s->size);
                for (int e = 0; e < s->effect_count; e++)
                    fprintf(f, " *   effect: %s\n", s->effects[e]);
                fprintf(f, " */\n");
            } else if (s) {
                fprintf(f, "/*   no named pattern (detail: %s) */\n",
                        s->detail[0] ? s->detail : "-");
                unknown++;
            } else {
                fprintf(f, "/*   no symbolic semantics recovered */\n");
                unknown++;
            }
            listed++;
        }
        out->handlers_listed = listed;
        out->unknown_handlers = unknown;
        fprintf(f, "\n");
    }

    /* ---- 3. branch conditions (inventory) ---- */
    if (br && br->count) {
        fprintf(f, "/* ================= 3. proven branch conditions"
                   " ================= */\n\n");
        for (int i = 0; i < br->count; i++) {
            VmBranchInfo *b = &br->br[i];
            fprintf(f, "/* handler RVA 0x%llX - %d successors over %d instances */\n",
                    (unsigned long long)b->handler_rva, b->successors,
                    b->instances);
            if (!b->is_branch) {
                fprintf(f, "/*   %s */\n", b->detail);
                continue;
            }
            if (b->cond_kind == 0) {
                long long off = m->vm_stack_base
                    ? (long long)(b->cond_addr - m->vm_stack_base) : -1;
                fprintf(f, "if (vmstack[%lld] == v) {\n", off);
                for (int s = 0; s < VMB_MAX_SUCC; s++) {
                    if (!b->succ[s].count) continue;
                    fprintf(f, "    /* vmstack[%lld] == 0x%llX ->"
                              " handler 0x%llX  (%d times) */\n",
                            off, (unsigned long long)b->succ[s].value,
                            (unsigned long long)b->succ[s].to_rva,
                            b->succ[s].count);
                }
                fprintf(f, "}\n");
            } else {
                fprintf(f, "/*   cond kind %d (non-byte condition) */\n",
                        b->cond_kind);
            }
        }
        fprintf(f, "\n");
    }

    /* ---- 4. rolling key ---- */
    if (m->rolling_count) {
        fprintf(f, "/* ================= 4. rolling key transforms"
                   " ================= */\n\n");
        for (int i = 0; i < m->rolling_count; i++)
            fprintf(f, "k = %s(k, 0x%llX);   /* per handler RVA 0x%llX;"
                      " verified on %d/%d steps */\n",
                    m->rolling[i].op, (unsigned long long)m->rolling[i].k,
                    (unsigned long long)m->rolling[i].handler_rva,
                    m->rolling[i].steps, m->rolling[i].total);
        fprintf(f, "\n");
    }

    /* ---- 5. execution order (first instances, capped) ---- */
    {
        fprintf(f, "/* ================= 5. execution order"
                   " (first %d instances) ================= */\n\n",
                h->count < 512 ? (int)h->count : 512);
        int shown = 0;
        for (DWORD64 i = 0; i < h->count && shown < 512; i++) {
            VmHandlerExec *x = &h->exec[i];
            const VmSemantics *s = psd_sem_for(sem, x->handler_rva);
            fprintf(f, "%-4d: H_%08llX", (int)i,
                    (unsigned long long)x->handler_rva);
            if (s && s->matched) fprintf(f, "  /* %s */", s->pattern);
            else fprintf(f, "  /* ? */");
            fprintf(f, "\n");
            shown++;
        }
        out->instances_listed = shown;
        fprintf(f, "\n");
    }

    /* ---- 6. CFG edges ---- */
    if (cfg && cfg->edge_count) {
        fprintf(f, "/* ================= 6. handler CFG (edges by count)"
                   " ================= */\n\n");
        int lim = cfg->edge_count < 64 ? cfg->edge_count : 64;
        for (int i = 0; i < lim; i++) {
            VmCfgEdge *e = &cfg->edges[i];
            fprintf(f, "H_%08llX -> H_%08llX   /* %d times%s%s */\n",
                    (unsigned long long)e->handler_rva,
                    (unsigned long long)e->to_rva, e->count,
                    e->condition[0] ? ", cond: " : "",
                    e->condition[0] ? e->condition : "");
        }
        fprintf(f, "\n");
    }

    fprintf(f, "#endif /* degraded partial listing, not validated */\n");
    fclose(f);

    out->generated = 1;
    out->degraded = 1;
    snprintf(out->path_source, sizeof(out->path_source), "%s", path);
    snprintf(out->verdict, sizeof(out->verdict),
             "degraded partial listing (not validated)");
    out->validation_compiled = 0;
    out->validation_ran = 0;
    (void)r;
    return 1;
}
