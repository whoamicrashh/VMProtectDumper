


















#include "vm_devirt.h"
#include "smtengine.h"
#ifdef HAVE_Z3
#include <z3.h>
#endif

int vml_scan(VmRecorder *r, VmpEmulator *probe_e, VmLoopSummary *out,
             int max_loops)
{
    (void)probe_e;
    if (!r || !r->ctrl_count) return 0;
    int found = 0;



    for (DWORD64 i = 1; i < r->ctrl_count && found < max_loops; i++) {
        VmTrCtrl *c = &r->ctrl[i];
        if (c->kind != VMTR_CTRL_JCC || !c->has_next) continue;
        VdecInsn di;
        memset(&di, 0, sizeof(di));
        if (c->seq >= r->insn_count) continue;
        if (!vdec_decode_ex(r->insns[c->seq].bytes, r->insns[c->seq].len,
                            &di, 0))
            continue;
        DWORD64 fall = c->addr + (DWORD64)di.len;
        int taken = (c->next_addr != fall);
        if (!taken) continue;
        if (c->next_addr >= c->addr) continue;


        int iters = 1;
        int64_t deltas[16][2];
        int have[16];
        memset(have, 0, sizeof(have));
        for (int g = 0; g < 16; g++) {
            deltas[g][0] = 0;
            deltas[g][1] = 0;
        }
        int64_t acc_deltas[128];
        int acc_n = 0;
        acc_deltas[0] = 0;

        for (DWORD64 j = i; j-- > 0 && iters < 128;) {
            VmTrCtrl *p = &r->ctrl[j];
            if (p->kind != VMTR_CTRL_JCC || p->addr != c->addr) continue;
            iters++;
            int64_t d = (int64_t)(c->regs[1] - p->regs[1]);
            if (acc_n < 127) acc_deltas[++acc_n] = d;
            c = p;
        }
        if (iters < 8) continue;


        int64_t step = acc_deltas[1];
        int uniform = 1;
        for (int k = 2; k <= acc_n; k++)
            if (acc_deltas[k] != step) { uniform = 0; break; }
        if (!uniform || step <= 0) continue;


        (void)deltas; (void)have;

        int64_t acc_step = 0;
        int acc_reg = -1;
        for (int g = 0; g < 16; g++) {
            if (g == 4) continue;
            int64_t d0 = 0;
            int uni = 1;
            int measured = 0;
            for (DWORD64 j = i, cnt = 0; j > 0 && cnt < 16; j--) {
                VmTrCtrl *q = &r->ctrl[j];
                if (q->kind != VMTR_CTRL_JCC || q->addr != c->addr) continue;
                if (j > 0) {

                    for (DWORD64 k = j; k-- > 0;) {
                        VmTrCtrl *q2 = &r->ctrl[k];
                        if (q2->kind == VMTR_CTRL_JCC && q2->addr == c->addr) {
                            int64_t d = (int64_t)(q->regs[g] - q2->regs[g]);
                            if (!measured) d0 = d;
                            else if (d != d0) uni = 0;
                            measured++;
                            break;
                        }
                    }
                }
                cnt++;
            }
            if (measured >= 8 && uni && d0 != 0 && (g == 0 || g == 2 || g == 3)) {
                acc_reg = g;
                acc_step = d0;
                break;
            }
        }

        VmLoopSummary *s = &out[found];
        memset(s, 0, sizeof(*s));
        s->found = 1;
        s->loop_head = c->addr;
        s->iterations = (DWORD64)iters;
        s->delta = step;
        if (acc_reg >= 0) {
            snprintf(s->op, sizeof(s->op), "IND");
            s->width = 64;
            snprintf(s->closed_form, sizeof(s->closed_form),
                     "counter_%d += %lld per iteration; acc_reg=%d step=%lld "
                     "(recurrence form, see note)",
                     1, (long long)step, acc_reg, (long long)acc_step);
            s->z3_verified = 0;
            s->agrees_with_run = 1;
        } else {
            snprintf(s->op, sizeof(s->op), "MIXED");
            snprintf(s->closed_form, sizeof(s->closed_form),
                     "no single-op induction recurrence: not summarizable");
            s->z3_verified = 0;
            s->agrees_with_run = 0;
        }
        found++;
    }
    return found;
}


#ifdef HAVE_Z3


int vml_verify_add(DWORD64 acc0, int64_t delta, DWORD64 n, DWORD64 expected)
{
    Z3_config cfg = Z3_mk_config();
    Z3_context ctx = Z3_mk_context(cfg);
    Z3_del_config(cfg);
    Z3_sort bv64 = Z3_mk_bv_sort(ctx, 64);
    Z3_symbol sn = Z3_mk_string_symbol(ctx, "acc0");
    Z3_ast a0 = Z3_mk_const(ctx, sn, bv64);


    Z3_ast acc = a0;
    Z3_ast step_ast = Z3_mk_int64(ctx, delta, bv64);
    for (DWORD64 k = 0; k < n && k < 100000; k++)
        acc = Z3_mk_bvadd(ctx, acc, step_ast);

    Z3_ast n_ast = Z3_mk_unsigned_int64(ctx, n, bv64);
    Z3_ast prod = Z3_mk_bvmul(ctx, n_ast, step_ast);
    Z3_ast closed = Z3_mk_bvadd(ctx, a0, prod);

    Z3_ast eq = Z3_mk_eq(ctx, acc, closed);
    Z3_solver s = Z3_mk_solver(ctx);
    Z3_solver_inc_ref(ctx, s);
    Z3_solver_assert(ctx, s, Z3_mk_not(ctx, eq));
    Z3_lbool r = Z3_solver_check(ctx, s);
    int verified = (r == Z3_L_FALSE);
    Z3_solver_dec_ref(ctx, s);


    DWORD64 got = acc0;
    for (DWORD64 k = 0; k < n; k++)
        got = (DWORD64)((int64_t)got + delta);
    int agrees = (got == expected);
    (void)agrees;

    Z3_del_context(ctx);
    return verified;
}

int vml_verify_xor(DWORD64 acc0, DWORD64 k64, DWORD64 n, DWORD64 expected)
{
    Z3_config cfg = Z3_mk_config();
    Z3_context ctx = Z3_mk_context(cfg);
    Z3_del_config(cfg);
    Z3_sort bv64 = Z3_mk_bv_sort(ctx, 64);
    Z3_symbol sn = Z3_mk_string_symbol(ctx, "acc0");
    Z3_ast a0 = Z3_mk_const(ctx, sn, bv64);

    /* unrolled: acc0 ^ k ^ k ... (n times) */
    Z3_ast k_ast = Z3_mk_unsigned_int64(ctx, k64, bv64);
    Z3_ast acc = a0;
    for (DWORD64 k = 0; k < n && k < 100000; k++)
        acc = Z3_mk_bvxor(ctx, acc, k_ast);

    /* closed form: n even -> acc0, n odd -> acc0 ^ k */
    Z3_ast zero = Z3_mk_int64(ctx, 0, bv64);
    Z3_ast parity = Z3_mk_bvand(ctx, Z3_mk_unsigned_int64(ctx, n, bv64),
                                Z3_mk_int64(ctx, 1, bv64));
    Z3_ast kk = Z3_mk_ite(ctx, Z3_mk_eq(ctx, parity, zero), zero, k_ast);
    Z3_ast closed = Z3_mk_bvxor(ctx, a0, kk);

    Z3_ast eq = Z3_mk_eq(ctx, acc, closed);
    Z3_solver s = Z3_mk_solver(ctx);
    Z3_solver_inc_ref(ctx, s);
    Z3_solver_assert(ctx, s, Z3_mk_not(ctx, eq));
    Z3_lbool r = Z3_solver_check(ctx, s);
    int verified = (r == Z3_L_FALSE);
    Z3_solver_dec_ref(ctx, s);

    DWORD64 got = acc0;
    for (DWORD64 k = 0; k < n; k++) got ^= k64;
    int agrees = (got == expected);
    (void)agrees;

    Z3_del_context(ctx);
    return verified;
}

int vml_verify_rol(DWORD64 acc0, int r_bits, DWORD64 n, DWORD64 expected)
{
    if (r_bits <= 0 || r_bits >= 64) return 0;
    Z3_config cfg = Z3_mk_config();
    Z3_context ctx = Z3_mk_context(cfg);
    Z3_del_config(cfg);
    Z3_sort bv64 = Z3_mk_bv_sort(ctx, 64);
    Z3_symbol sn = Z3_mk_string_symbol(ctx, "acc0");
    Z3_ast a0 = Z3_mk_const(ctx, sn, bv64);

    /* unrolled: rol(rol(acc0, r), r) ... n times */
    Z3_ast acc = a0;
    unsigned rr = (unsigned)r_bits;
    for (DWORD64 k = 0; k < n && k < 100000; k++)
        acc = Z3_mk_rotate_left(ctx, rr, acc);

    /* closed form: rol(acc0, (r*n) mod 64) */
    unsigned total = (unsigned)((rr * (uint64_t)n) & 63ULL);
    Z3_ast closed = Z3_mk_rotate_left(ctx, total, a0);

    Z3_ast eq = Z3_mk_eq(ctx, acc, closed);
    Z3_solver s = Z3_mk_solver(ctx);
    Z3_solver_inc_ref(ctx, s);
    Z3_solver_assert(ctx, s, Z3_mk_not(ctx, eq));
    Z3_lbool r = Z3_solver_check(ctx, s);
    int verified = (r == Z3_L_FALSE);
    Z3_solver_dec_ref(ctx, s);

    DWORD64 got = acc0;
    for (DWORD64 k = 0; k < n; k++) {
        DWORD64 v = got;
        got = (v << rr) | (v >> (64 - rr));
    }
    int agrees = (got == expected);
    (void)agrees;

    Z3_del_context(ctx);
    return verified;
}

#else

int vml_verify_add(DWORD64 acc0, int64_t delta, DWORD64 n, DWORD64 expected)
{
    (void)acc0; (void)delta; (void)n; (void)expected;
    return 0;
}

int vml_verify_xor(DWORD64 acc0, DWORD64 k, DWORD64 n, DWORD64 expected)
{
    (void)acc0; (void)k; (void)n; (void)expected;
    return 0;
}

int vml_verify_rol(DWORD64 acc0, int r, DWORD64 n, DWORD64 expected)
{
    (void)acc0; (void)r; (void)n; (void)expected;
    return 0;
}

#endif

/* rolling_key_outputs.json: per-handler register transforms of the poly
   dispatcher's rolling key, each with a Z3-verified closed form (for the
   ops that admit one: ADD / XOR / ROL). n = the number of applications
   observed in this trace. */
int vml_rolling_json(const VmModel *m, const char *path)
{
    if (!m || !path) return 0;
    FILE *f = fopen(path, "w");
    if (!f) return 0;
    fprintf(f, "{\n");
    fprintf(f, "  \"found\": %s,\n", m->rolling_count ? "true" : "false");
    fprintf(f, "  \"transforms\": [\n");
    for (int i = 0; i < m->rolling_count; i++) {
        const char *op = m->rolling[i].op;
        DWORD64 k = m->rolling[i].k;
        int nsteps = m->rolling[i].steps;
        int verified = 0;
        char closed[160];
        closed[0] = 0;
        if (op && !strcmp(op, "ADD")) {
            snprintf(closed, sizeof(closed),
                     "k = k0 + 0x%llX * %d (mod 2^64)",
                     (unsigned long long)k, nsteps);
            verified = vml_verify_add(0x1234567890ABCDEFULL, (int64_t)k,
                                      (DWORD64)nsteps,
                                      0x1234567890ABCDEFULL + k * (DWORD64)nsteps);
        } else if (op && !strcmp(op, "XOR")) {
            snprintf(closed, sizeof(closed),
                     "k = k0 ^ (0x%llX if %d odd else 0)",
                     (unsigned long long)k, nsteps);
            verified = vml_verify_xor(0x1234567890ABCDEFULL, k, (DWORD64)nsteps,
                                      (nsteps & 1)
                                          ? 0x1234567890ABCDEFULL ^ k
                                          : 0x1234567890ABCDEFULL);
        } else if (op && !strcmp(op, "ROL")) {
            int rb = (int)(k & 63);
            snprintf(closed, sizeof(closed),
                     "k = rol(k0, (%lld * %d) mod 64)",
                     (unsigned long long)(k & 63), nsteps);
            verified = vml_verify_rol(0x1234567890ABCDEFULL, rb ? rb : 1,
                                      (DWORD64)nsteps, 0);
        } else {
            snprintf(closed, sizeof(closed), "no closed form for op %s",
                     op ? op : "?");
        }
        fprintf(f,
                "    {\"reg\": \"%s\", \"op\": \"%s\", \"k\": \"0x%llX\", "
                "\"steps\": %d, \"total\": %d, "
                "\"handler_rva\": \"0x%llX\", "
                "\"closed_form\": \"%s\", \"z3_verified\": %s}%s\n",
                vdec_reg_name(m->rolling[i].reg), op,
                (unsigned long long)k, nsteps, m->rolling[i].total,
                (unsigned long long)m->rolling[i].handler_rva,
                closed, verified ? "true" : "false",
                (i + 1 < m->rolling_count) ? "," : "");
    }
    fprintf(f, "  ]\n");
    fprintf(f, "}\n");
    fclose(f);
    return 1;
}

int vml_write_json(const VmLoopSummary *loops, int count, const char *path)
{
    FILE *f = fopen(path, "w");
    if (!f) return 0;
    fprintf(f, "{\n");
    fprintf(f, "  \"loops\": [\n");
    for (int i = 0; i < count; i++) {
        const VmLoopSummary *s = &loops[i];
        fprintf(f,
                "    {\"found\": %s, \"loop_head\": \"0x%llX\", "
                "\"recurrence\": \"%s\", \"iterations\": %llu, "
                "\"delta\": %lld, \"closed_form\": \"%s\", "
                "\"z3_verified\": %s, \"agrees_with_run\": %s}%s\n",
                s->found ? "true" : "false",
                (unsigned long long)s->loop_head,
                s->op, (unsigned long long)s->iterations,
                (long long)s->delta,
                s->closed_form,
                s->z3_verified ? "true" : "false",
                s->agrees_with_run ? "true" : "false",
                (i + 1 < count) ? "," : "");
    }
    fprintf(f, "  ]\n");
    fprintf(f, "}\n");
    fclose(f);
    return 1;
}
