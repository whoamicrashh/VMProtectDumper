



















#include "vm_devirt.h"
#include "smtengine.h"

static DWORD64 vmh_jread8_back(VmRecorder *r, DWORD64 upto_excl,
                               DWORD64 addr, int *found)
{
    *found = 0;
    if (!r) return 0;
    DWORD64 start = upto_excl < r->write_count ? upto_excl : r->write_count;
    DWORD64 stop = start > 65536 ? start - 65536 : 0;
    for (DWORD64 w = start; w-- > stop;) {
        VmTrWrite *t = &r->writes[w];
        if (t->size == 8 && !t->partial && t->addr == addr) {
            *found = 1;
            return t->value;
        }
    }
    return 0;
}

static DWORD64 vmh_jread8_fwd(VmRecorder *r, DWORD64 from, DWORD64 to_excl,
                              DWORD64 addr, int *found)
{
    *found = 0;
    if (!r) return 0;
    for (DWORD64 w = from; w < to_excl && w < r->write_count; w++) {
        VmTrWrite *t = &r->writes[w];
        if (t->size == 8 && !t->partial && t->addr == addr) {
            *found = 1;
            return t->value;
        }
    }
    return 0;
}

/* ---- poly (stack-carried dispatch) classifier -------------------------- */

#define POLY_MAX_INST   16
#define POLY_BIN_CAND   9

enum {
    Z_VSTACK = 0, Z_CTX, Z_SCRATCH, Z_OTHER,
};

static int poly_zone(VmModel *m, DWORD64 vsp, DWORD64 addr)
{
    if (addr < vsp + 8 && addr >= vsp - 0x400) return Z_VSTACK;
    if (m->vm_ctx_base && addr >= m->vm_ctx_base &&
        addr < m->vm_ctx_base + 0x400) return Z_CTX;
    if (m->vm_scratch_lo && addr >= m->vm_scratch_lo &&
        addr < m->vm_scratch_hi) return Z_SCRATCH;
    return Z_OTHER;
}

static const char *poly_bin_names[POLY_BIN_CAND] = {
    "BINOP_ADD", "BINOP_SUB", "BINOP_XOR", "BINOP_AND", "BINOP_OR",
    "BINOP_MUL", "BINOP_ROL", "BINOP_SHL", "BINOP_SHR",
};

/* journal proof for one instance: operands at [vsp-8],[vsp-16], result at
   [vsp_out-8]; returns bitset of surviving candidates */
static int poly_binop_instance(VmRecorder *r, VmHandlerExec *x)
{
    int fa = 0, fb = 0, fr = 0;
    DWORD64 va = vmh_jread8_back(r, x->write_idx_first, x->vsp_in - 8, &fa);
    DWORD64 vb = vmh_jread8_back(r, x->write_idx_first, x->vsp_in - 16, &fb);
    DWORD64 vr = vmh_jread8_fwd(r, x->write_idx_first, x->write_idx_last,
                                x->vsp_out - 8, &fr);
    if (!fa || !fb || !fr) return 0;
    int alive = 0;
    if (va + vb == vr) alive |= 1 << 0;
    if (vb - va == vr) alive |= 1 << 1;
    if ((va ^ vb) == vr) alive |= 1 << 2;
    if ((va & vb) == vr) alive |= 1 << 3;
    if ((va | vb) == vr) alive |= 1 << 4;
    if (va * vb == vr) alive |= 1 << 5;
    for (int sh = 1; sh < 64; sh++) {
        DWORD64 rr = (va << sh) | (va >> (64 - sh));
        if (rr == vr) { alive |= 1 << 6; break; }
    }
    if (vb != 0 && va < (1ULL << 63) && (va << (vb & 63)) == vr) alive |= 1 << 7;
    if (va != 0 && (va >> (vb & 63)) == vr) alive |= 1 << 8;
    return alive;
}

typedef struct {
    char pattern[48];
    char cls[24];
    int vsp_delta;
    int ok;
} PolyVote;

static void poly_vote_name(PolyVote *v, const char *pat, const char *cls,
                           int vsp_delta)
{
    snprintf(v->pattern, sizeof(v->pattern), "%s", pat);
    snprintf(v->cls, sizeof(v->cls), "%s", cls);
    v->vsp_delta = vsp_delta;
    v->ok = 1;
}

/* classify ONE instance from its replay effects */
static void poly_classify_instance(VmModel *m, VmHandlerExec *x,
                                   VmSymState *S, int call_boundary,
                                   int own_ret, VmRecorder *r,
                                   PolyVote *out, DWORD64 *imm_out)
{
    memset(out, 0, sizeof(*out));
    *imm_out = 0;
    int64_t sd = (int64_t)(x->vsp_out - x->vsp_in);
    DWORD64 vsp = x->vsp_in;

    int wc = vmsx_write_count(S);
    if (wc > 16) wc = 16;
    DWORD64 w_addr[16], w_val[16];
    int w_sym[16], w_sz[16];
    int sem_st_n = 0;
    DWORD64 st_addr[8], st_val[8];
    int st_sz[8], st_zone[8];
    for (int i = 0; i < wc; i++) {
        /* vmsx_write_at does not report size; recover it via a probe write is
           not possible - record address/value only, size from journal below */
        vmsx_write_at(S, i, &w_addr[i], &w_val[i], &w_sym[i]);
    }
    (void)w_sz;
    int lc = vmsx_load_count(S);
    if (lc > 16) lc = 16;
    DWORD64 l_addr[16], l_val[16];
    int l_sz[16], l_zone[16];
    int sem_ld_n = 0;
    for (int i = 0; i < lc; i++)
        vmsx_load_at(S, i, &l_addr[i], &l_val[i], &l_sz[i]);

    for (int i = 0; i < wc && sem_st_n < 8; i++) {
        int z = poly_zone(m, vsp, w_addr[i]);
        if (z == Z_SCRATCH) continue;
        /* inside the scratch zone the dispatch decrypt writes; the vstack
           slots below the current push top are still semantic (they are the
           saved VM state) - Z_VSTACK and Z_CTX and Z_OTHER are semantic */
        st_addr[sem_st_n] = w_addr[i];
        st_val[sem_st_n] = w_val[i];
        st_zone[sem_st_n] = z;
        /* size: look up the journal for this addr within the window */
        st_sz[sem_st_n] = 8;
        for (DWORD64 wq = x->write_idx_first;
             wq < x->write_idx_last && wq < r->write_count; wq++) {
            if (r->writes[wq].addr == w_addr[i] && !r->writes[wq].partial) {
                st_sz[sem_st_n] = r->writes[wq].size;
                break;
            }
        }
        sem_st_n++;
    }
    for (int i = 0; i < lc && sem_ld_n < 8; i++) {
        l_zone[i] = poly_zone(m, vsp, l_addr[i]);
        if (l_zone[i] != Z_SCRATCH) sem_ld_n++;
    }

    if (own_ret) { poly_vote_name(out, "VMEXIT", "exit", 0); return; }
    if (call_boundary) { poly_vote_name(out, "VM_VCALL", "call", 0); return; }

    int q_st = 0, b_st = 0, ctx_st = 0, other_st = 0;
    int q_st_vstack = 0;
    DWORD64 ctx_store_slot = 0, other_store_addr = 0;
    for (int i = 0; i < sem_st_n; i++) {
        if (st_sz[i] == 1) { b_st++; continue; }
        q_st++;
        if (st_zone[i] == Z_CTX) { ctx_st++; ctx_store_slot = st_addr[i]; }
        else if (st_zone[i] == Z_VSTACK) q_st_vstack++;
        else { other_st++; other_store_addr = st_addr[i]; }
    }
    int vstack_ld = 0, ctx_ld = 0, other_ld = 0;
    for (int i = 0; i < lc; i++) {
        if (l_zone[i] == Z_VSTACK) vstack_ld++;
        else if (l_zone[i] == Z_CTX) ctx_ld++;
        else if (l_zone[i] != Z_SCRATCH) other_ld++;
    }

    if (!sem_st_n && !sem_ld_n) {
        if (sd != 0) poly_vote_name(out, "ADD_VSP", "stack", (int)sd);
        else poly_vote_name(out, "VM_NOP", "dispatch", 0);
        return;
    }
    if (q_st == 1 && b_st == 0 && ctx_st == 0 && other_st == 0 &&
        q_st_vstack == 1 && ctx_ld == 0 && vstack_ld >= 2 &&
        st_addr[0] == vsp - 8) {
        poly_vote_name(out, "VM_CMP", "compare", (int)sd);
        *imm_out = st_val[0];
        return;
    }
    if (q_st == 1 && b_st == 0 && ctx_st == 0 && other_st == 0 &&
        q_st_vstack == 1 && st_addr[0] == vsp - 8) {
        if (ctx_ld >= 1) {
            int slot = -1;
            for (int i = 0; i < lc; i++)
                if (l_zone[i] == Z_CTX) slot = (int)(l_addr[i] - m->vm_ctx_base) / 8;
            char nm[32];
            snprintf(nm, sizeof(nm), "PUSH_CTX_v%d", slot);
            poly_vote_name(out, nm, "regfile", -8);
        } else {
            poly_vote_name(out, "PUSH", "stack", -8);
        }
        *imm_out = st_val[0];
        return;
    }
    if (q_st == 1 && b_st == 0 && ctx_st == 1 && other_st == 0) {
        int slot = (int)((ctx_store_slot - m->vm_ctx_base) / 8);
        char nm[32];
        if (vstack_ld >= 1)
            snprintf(nm, sizeof(nm), "POP_CTX_v%d", slot);
        else
            snprintf(nm, sizeof(nm), "SET_REG_v%d", slot);
        poly_vote_name(out, nm, "regfile", (int)sd);
        return;
    }
    if (q_st == 1 && b_st == 0 && ctx_st == 0 && other_st == 1) {
        poly_vote_name(out, "VM_STORE64", "memory", (int)sd);
        return;
    }
    if (q_st == 0 && b_st >= 1 && sem_ld_n >= 1) {
        poly_vote_name(out, "VM_CMP", "compare", (int)sd);
        *imm_out = st_val[0] & 0xFF;
        return;
    }
    if (sem_st_n == 0 && sem_ld_n >= 1) {
        if (ctx_ld >= 1) {
            int slot = -1;
            for (int i = 0; i < lc; i++)
                if (l_zone[i] == Z_CTX) slot = (int)(l_addr[i] - m->vm_ctx_base) / 8;
            char nm[32];
            snprintf(nm, sizeof(nm), "READ_REG_v%d", slot);
            poly_vote_name(out, nm, "regfile", (int)sd);
        } else if (other_ld >= 1) {
            poly_vote_name(out, "VM_LOAD64", "memory", (int)sd);
        } else {
            poly_vote_name(out, "VM_POP", "stack", (int)sd);
        }
        return;
    }
    /* binop shape: two vstack qword loads, one vstack qword store, pop2push1 */
    if (q_st == 1 && q_st_vstack == 1 && vstack_ld >= 2 && st_addr[0] != vsp - 8) {
        poly_vote_name(out, "BINOP", "vstack-arith", (int)sd);
        return;
    }
    if (q_st >= 2 || (q_st >= 1 && b_st >= 1)) {
        poly_vote_name(out, "VM_MULTI", "compound", (int)sd);
        return;
    }
    poly_vote_name(out, "UNKNOWN", "other", (int)sd);
}

static int vms_analyze_poly(VmRecorder *r, const char *pe_path, VmModel *m,
                            VmHandlerStats *h, VmSemanticsSet *out,
                            VmBranchInventory *br)
{
    memset(out, 0, sizeof(*out));
    if (!r || !m || !m->vm_poly || !h || !h->count) return 0;
    VmsReplay *rp = vms_replay_open(r, pe_path);
    if (!rp) return 0;

    long long matched_inst = 0, agreed_inst = 0;

    for (int k = 0; k < h->agg_count && out->count < VMS_MAX_HANDLERS; k++) {
        DWORD64 handler_rva = h->agg[k].handler_rva;
        VmSemantics *se = &out->sem[out->count];
        memset(se, 0, sizeof(*se));
        se->vip_delta = (int)h->agg[k].vip_delta_mode;
        se->vsp_delta = (int)h->agg[k].vsp_delta_mode;
        se->size = h->agg[k].writes_mode;

        PolyVote votes[POLY_MAX_INST];
        DWORD64 imms[POLY_MAX_INST];
        int64_t deltas[POLY_MAX_INST];
        int vn = 0;
        int call_any = 0, ret_any = 0;
        int bin_alive = 0, bin_solved = 0, bin_first = 1;
        int64_t delta_sum = 0;

        for (DWORD64 bi = 0; bi < h->count && vn < POLY_MAX_INST; bi++) {
            VmHandlerExec *x = &h->exec[bi];
            if (x->handler_rva != handler_rva) continue;
            VmSymState *S = vmsx_new(vms_replay_read, rp);
            if (!S) continue;
            vms_replay_seek(rp, (DWORD64)x->insn_first);
            for (int g = 0; g < 16; g++)
                vmsx_set_reg64(S, g, x->entry_regs[g]);
            vmsx_set_eflags(S, x->entry_eflags);
            int call_boundary = 0, own_ret = 0;
            for (DWORD64 s = (DWORD64)x->insn_first;
                 s < (DWORD64)(x->insn_first + x->insn_count) &&
                 s < r->insn_count; s++) {
                VmTrInsn *t = &r->insns[s];
                int taken_dir = 0;
                VdecInsn di;
                memset(&di, 0, sizeof(di));
                if (vdec_decode_ex(t->bytes, t->len, &di, 0) && di.is_conditional) {
                    for (DWORD64 c2 = 0; c2 < r->ctrl_count; c2++) {
                        if (r->ctrl[c2].seq == s && r->ctrl[c2].has_next) {
                            DWORD64 fall = t->addr + (DWORD64)di.len;
                            taken_dir = (r->ctrl[c2].next_addr != fall);
                            break;
                        }
                    }
                }
                vmsx_exec(S, t->bytes, t->len, t->addr, taken_dir);
                if (vmsx_stopped(S)) {
                    const char *why = vmsx_stop_reason(S);
                    if (strcmp(why, "ret replayed") == 0 ||
                        strcmp(why, "call boundary") == 0) {
                        if (strcmp(why, "call boundary") == 0) call_boundary = 1;
                        else if (!call_boundary) own_ret = 1;
                        vmsx_continue(S);
                        if (vmsx_stopped(S)) break;
                        continue;
                    }
                    break;
                }
            }
            call_any |= call_boundary;
            ret_any |= own_ret;

            int alive = poly_binop_instance(r, x);
            if (alive) {
                bin_solved++;
                if (bin_first) { bin_alive = alive; bin_first = 0; }
                else bin_alive &= alive;
            }

            poly_classify_instance(m, x, S, call_any ? 0 : call_boundary,
                                   own_ret, r, &votes[vn], &imms[vn]);
            deltas[vn] = (int64_t)(x->vsp_out - x->vsp_in);
            delta_sum += deltas[vn];
            vn++;
            vmsx_free(S);
        }

        if (!vn) continue;
        se->instances_total = (int)h->agg[k].instances;
        (void)delta_sum;

        /* vote */
        int best = -1, best_n = 0;
        for (int i = 0; i < vn; i++) {
            if (!votes[i].ok) continue;
            int n = 1;
            for (int j = 0; j < vn; j++)
                if (j != i && strcmp(votes[i].pattern, votes[j].pattern) == 0)
                    n++;
            if (n > best_n || (n == best_n && best >= 0 &&
                               strcmp(votes[i].pattern, "UNKNOWN") != 0 &&
                               strcmp(votes[best].pattern, "UNKNOWN") == 0)) {
                best = i; best_n = n;
            }
        }
        if (best < 0) best = 0, best_n = 1;

        char pattern[48];
        snprintf(pattern, sizeof(pattern), "%s", votes[best].pattern);
        const char *cls = votes[best].cls;

        /* refine: BINOP op via journal intersection */
        if (strcmp(pattern, "BINOP") == 0 && bin_solved >= 1) {
            int na = 0, pick = -1;
            for (int q = 0; q < POLY_BIN_CAND; q++)
                if (bin_alive & (1 << q)) { na++; if (pick < 0) pick = q; }
            if (na == 1)
                snprintf(pattern, sizeof(pattern), "%s", poly_bin_names[pick]);
        }
        /* refine: PUSH with constant value across instances -> PUSH_IMM */
        if ((strcmp(pattern, "PUSH") == 0 || strcmp(pattern, "VM_CMP") == 0) &&
            vn >= 4) {
            int same = 1;
            for (int i = 1; i < vn; i++)
                if (imms[i] != imms[0]) { same = 0; break; }
            if (same) {
                se->imm = (int64_t)imms[0];
                if (strcmp(pattern, "PUSH") == 0)
                    snprintf(pattern, sizeof(pattern), "PUSH_IMM%lld",
                             (long long)imms[0]);
                else
                    snprintf(pattern, sizeof(pattern),
                             "VM_CMP_FLAG%lld", (long long)imms[0]);
            }
        }
        /* refine: VM_NOP / VM_POP handlers that are proven branch handlers */
        if (br) {
            for (int b = 0; b < br->count; b++) {
                if (br->br[b].handler_rva != handler_rva) continue;
                if (br->br[b].is_branch) {
                    snprintf(pattern, sizeof(pattern), "VM_BRANCH");
                    cls = "control-flow";
                }
                break;
            }
        }

        snprintf(se->pattern, sizeof(se->pattern), "%s", pattern);
        snprintf(se->class_name, sizeof(se->class_name), "%s", cls);
        se->matched = (strcmp(pattern, "UNKNOWN") != 0);
        se->instances_voted = best_n;
        se->variants = 0;
        for (int i = 0; i < vn; i++)
            if (votes[i].ok && strcmp(votes[i].pattern, pattern) != 0)
                se->variants++;

        /* agreement: predicted vsp delta vs observed majority delta */
        int maj_delta = 0, maj_n = 0;
        for (int i = 0; i < vn; i++) {
            int n = 1;
            for (int j = 0; j < vn; j++)
                if (deltas[j] == deltas[i]) n++;
            if (n > maj_n) { maj_n = n; maj_delta = (int)deltas[i]; }
        }
        se->vsp_delta = maj_delta;
        int agrees = (votes[best].vsp_delta == maj_delta) ? 1 : 0;
        if (strcmp(pattern, "VM_NOP") == 0 || strcmp(pattern, "VM_VCALL") == 0 ||
            strcmp(pattern, "VMEXIT") == 0 || strcmp(pattern, "VM_BRANCH") == 0)
            agrees = 1;

        if (se->matched) {
            out->matched++;
            matched_inst += best_n;
        }
        if (agrees) {
            out->agreed_with_trace++;
            agreed_inst += vn;
        }
        snprintf(se->detail, sizeof(se->detail),
                 "poly vote %d/%d instances%s", best_n, vn,
                 call_any ? ", call boundary" : "");
        out->handler_rva[out->count] = handler_rva;
        out->count++;
    }

    vms_replay_close(rp);
    out->total_instances = (int)h->count;
    out->matched_instances = matched_inst;
    out->agreed_instances = agreed_inst;
    return 1;
}


int vms_analyze(VmRecorder *r, const char *pe_path, VmModel *m,
                VmHandlerStats *h, VmSemanticsSet *out,
                VmBranchInventory *branches)
{
    memset(out, 0, sizeof(*out));
    if (!r || !m || !m->found || !h || !h->count) return 0;

    if (m->vm_poly)
        return vms_analyze_poly(r, pe_path, m, h, out, branches);

    VmsReplay *rp = vms_replay_open(r, pe_path);
    if (!rp) return 0;

    int agreed = 0;

    for (int k = 0; k < h->agg_count && out->count < VMS_MAX_HANDLERS; k++) {
        DWORD64 handler_rva = h->agg[k].handler_rva;
        VmSemantics *se = &out->sem[out->count];
        memset(se, 0, sizeof(*se));
        se->matched = 0;
        se->vip_delta = (int)h->agg[k].vip_delta_mode;
        se->vsp_delta = (int)h->agg[k].vsp_delta_mode;
        se->size = h->agg[k].writes_mode;

        if (!vmsx_z3_active()) {

            snprintf(se->pattern, sizeof(se->pattern), "delta-only");
            snprintf(se->class_name, sizeof(se->class_name), "unclassified");
            out->handler_rva[out->count++] = handler_rva;
            continue;
        }


        DWORD64 d0_seq = 0, d1_seq = 0;
        DWORD64 regs[16];
        unsigned int eflags = 0;
        int found = 0;
        int call_boundary_hit = 0;
        int own_ret_hit = 0;
        for (DWORD64 bi = 0; bi < h->count && !found; bi++) {
            VmHandlerExec *x = &h->exec[bi];
            if (x->handler_rva != handler_rva) continue;
            d0_seq = (DWORD64)x->insn_first;
            d1_seq = d0_seq + (DWORD64)x->insn_count - 1;
            for (int g = 0; g < 16; g++) regs[g] = x->entry_regs[g];
            eflags = x->entry_eflags;
            found = 1;
        }
        if (!found) continue;






        int bin_alive[6] = {1, 1, 1, 1, 1, 1};
        int bin_solved = 0;
        if (h->agg[k].writes_mode == 1) {
            int inst_seen = 0;
            for (DWORD64 bi = 0; bi < h->count && inst_seen < 8; bi++) {
                VmHandlerExec *x = &h->exec[bi];
                if (x->handler_rva != handler_rva) continue;
                inst_seen++;
                int fa = 0, fb = 0, fr = 0;
                DWORD64 va = vmh_jread8_back(r, x->write_idx_first,
                                            x->vsp_in, &fa);
                DWORD64 vb = vmh_jread8_back(r, x->write_idx_first,
                                            x->vsp_in + 8, &fb);
                DWORD64 vr = vmh_jread8_fwd(r, x->write_idx_first,
                                           x->write_idx_last,
                                           x->vsp_in + 8, &fr);
                if (!fa || !fb || !fr) continue;
                bin_solved++;
                if (va + vb != vr) bin_alive[0] = 0;
                if (vb - va != vr) bin_alive[1] = 0;
                if ((va ^ vb) != vr) bin_alive[2] = 0;
                if ((va & vb) != vr) bin_alive[3] = 0;
                if ((va | vb) != vr) bin_alive[4] = 0;
                if (va * vb != vr) bin_alive[5] = 0;
            }
        }

        VmSymState *S = vmsx_new(vms_replay_read, rp);
        if (!S) continue;
        vms_replay_seek(rp, d0_seq);
        for (int g = 0; g < 16; g++)
            vmsx_set_reg64(S, g, regs[g]);
        vmsx_set_eflags(S, eflags);

        if (m->vip_reg >= 0) vmsx_seed_reg(S, m->vip_reg, "vip");
        if (m->vsp_reg >= 0) vmsx_seed_reg(S, m->vsp_reg, "vsp");
        if (m->ctx_reg >= 0) vmsx_seed_reg(S, m->ctx_reg, "ctx");
        if (m->base_reg >= 0) vmsx_seed_reg(S, m->base_reg, "ibase");

        for (DWORD64 s = d0_seq; s <= d1_seq && s < r->insn_count; s++) {
            VmTrInsn *t = &r->insns[s];
            int taken_dir = 0;
            VdecInsn di;
            memset(&di, 0, sizeof(di));
            if (vdec_decode_ex(t->bytes, t->len, &di, 0) && di.is_conditional) {
                for (DWORD64 c2 = 0; c2 < r->ctrl_count; c2++) {
                    if (r->ctrl[c2].seq == s && r->ctrl[c2].has_next) {
                        DWORD64 fall = t->addr + (DWORD64)di.len;
                        taken_dir = (r->ctrl[c2].next_addr != fall);
                        break;
                    }
                }
            }
            vmsx_exec(S, t->bytes, t->len, t->addr, taken_dir);
            if (vmsx_stopped(S)) {
                const char *why = vmsx_stop_reason(S);
                if (getenv("VMS_DEBUG9"))
                    printf("[vms-stop] rva=%llx s=%llu why=%s\n",
                           (unsigned long long)handler_rva,
                           (unsigned long long)s, why);


                if (strcmp(why, "ret replayed") == 0 ||
                    strcmp(why, "call boundary") == 0) {
                    if (strcmp(why, "call boundary") == 0) {
                        call_boundary_hit = 1;

                    } else if (!call_boundary_hit) {
                        own_ret_hit = 1;
                    }
                    vmsx_continue(S);
                    if (vmsx_stopped(S)) break;
                    continue;
                }
                break;
            }
        }



        int wc_all = vmsx_write_count(S);
        if (wc_all > VMS_MAX_EFFECTS) wc_all = VMS_MAX_EFFECTS;
        se->effect_count = wc_all;
        DWORD64 w_addr[8];
        DWORD64 w_val[8];
        int w_sym_addr[8];
        int wc = wc_all > 8 ? 8 : wc_all;
        for (int w = 0; w < wc; w++) {
            vmsx_write_at(S, w, &w_addr[w], &w_val[w], &w_sym_addr[w]);
            snprintf(se->effects[w], sizeof(se->effects[w]),
                     "store 0x%llx%s = 0x%llx",
                     (unsigned long long)w_addr[w],
                     w_sym_addr[w] ? "*" : "",
                     (unsigned long long)w_val[w]);
        }
        DWORD64 l_addr[8];
        DWORD64 l_val[8];
        int l_size[8];
        int lc = vmsx_load_count(S);
        if (lc > 8) lc = 8;
        DWORD64 vip_in = m->vip_reg >= 0 ? regs[m->vip_reg] : 0;
        DWORD64 vsp_in = m->vsp_reg >= 0 ? regs[m->vsp_reg] : 0;
        DWORD64 ctx_in = m->ctx_reg >= 0 ? regs[m->ctx_reg] : 0;
        for (int w = 0; w < lc; w++) {
            vmsx_load_at(S, w, &l_addr[w], &l_val[w], &l_size[w]);
            if (getenv("VMS_DEBUG"))
                printf("[vms] rva=%llx load[%d] @%llx sz=%d val=%llx "
                       "(vip_in=%llx vsp_in=%llx ctx_in=%llx d0=%llu d1=%llu)\n",
                       (unsigned long long)handler_rva, w,
                       (unsigned long long)l_addr[w], l_size[w],
                       (unsigned long long)l_val[w],
                       (unsigned long long)vip_in,
                       (unsigned long long)vsp_in,
                       (unsigned long long)ctx_in,
                       (unsigned long long)d0_seq,
                       (unsigned long long)d1_seq);
        }

        const char *jump_str = vmsx_jump_expr_str(S);
        if (jump_str)
            snprintf(se->detail, sizeof(se->detail), "jump=%s", jump_str);
        if (getenv("VMS_DEBUG2")) {
            printf("[vms2] rva=%llx regs:", (unsigned long long)handler_rva);
            for (int g = 0; g < 16; g++)
                printf(" %s=%llx", vdec_reg_name(g),
                       (unsigned long long)vmsx_reg64(S, g));
            printf("\n");
        }


        int sd = (int)h->agg[k].vsp_delta_mode;
        int vd = (int)h->agg[k].vip_delta_mode;
        int wcnt = h->agg[k].writes_mode;
        int64_t adiff = (int64_t)(w_addr[0] - ctx_in);
        int64_t vdiff = (int64_t)(w_addr[0] - vsp_in);
        int pattern_ok = 1;
        if (getenv("VMS_DEBUG8"))
            printf("[vms-cls] rva=%llx wcnt=%d wc_all=%d sd=%d vd=%d "
                   "adiff=%lld vdiff=%lld own_ret=%d call=%d "
                   "l0=%llx/%d l1=%llx/%d\n",
                   (unsigned long long)handler_rva, wcnt, wc_all, sd, vd,
                   (long long)adiff, (long long)vdiff, own_ret_hit,
                   call_boundary_hit,
                   (unsigned long long)(lc >= 1 ? l_addr[0] : 0),
                   (lc >= 1 ? l_size[0] : -1),
                   (unsigned long long)(lc >= 2 ? l_addr[1] : 0),
                   (lc >= 2 ? l_size[1] : -1));

        if (wcnt == 2 && adiff == 0x100) {
            snprintf(se->pattern, sizeof(se->pattern), "VM_CMP");
            snprintf(se->class_name, sizeof(se->class_name), "compare");
        } else if (wcnt == 1 && lc >= 2 && l_size[1] == 1 &&
                   l_addr[1] == l_val[0] && sd == 0) {

            snprintf(se->pattern, sizeof(se->pattern), "VM_LOAD8");
            snprintf(se->class_name, sizeof(se->class_name), "memory");
        } else if (wcnt == 1 && vdiff == -8) {



            if (lc >= 1 && l_addr[0] == vip_in && l_size[0] == 4)
                snprintf(se->pattern, sizeof(se->pattern), "PUSH_IMM32");
            else if (lc >= 2 && l_addr[0] == vip_in && l_size[0] == 1 &&
                     l_addr[1] >= ctx_in && l_addr[1] < ctx_in + 128)
                snprintf(se->pattern, sizeof(se->pattern), "PUSH_CTX");
            else if (lc >= 2 && l_addr[1] == l_val[0] && l_size[1] == 1)
                snprintf(se->pattern, sizeof(se->pattern), "VM_LOAD8");
            else if (lc >= 1 && (l_addr[0] == vsp_in || l_addr[0] == vsp_in - 8))
                snprintf(se->pattern, sizeof(se->pattern), "VM_LOAD8");
            else
                snprintf(se->pattern, sizeof(se->pattern), "PUSH");
            snprintf(se->class_name, sizeof(se->class_name), "stack");
        } else if (wcnt == 1 && adiff >= 0 && adiff < 128 && ctx_in) {
            snprintf(se->pattern, sizeof(se->pattern), "POP_CTX");
            snprintf(se->class_name, sizeof(se->class_name), "regfile");
        } else if (wcnt == 1 && vdiff == 8) {




            static const char *bin_cand[6] = {
                "BINOP_ADD", "BINOP_SUB", "BINOP_XOR",
                "BINOP_AND", "BINOP_OR", "BINOP_MUL"
            };
            const char *opname = "BINOP";
            {
                int na = 0, pick = -1;
                for (int q = 0; q < 6; q++)
                    if (bin_alive[q]) { na++; if (pick < 0) pick = q; }
                if (bin_solved && na == 1) opname = bin_cand[pick];
            }
            snprintf(se->pattern, sizeof(se->pattern), "%s", opname);
            snprintf(se->class_name, sizeof(se->class_name), "vstack-arith");
        } else if (call_boundary_hit) {
            snprintf(se->pattern, sizeof(se->pattern), "VM_VCALL");
            snprintf(se->class_name, sizeof(se->class_name), "call");
        } else if (wcnt == 1) {
            int from_vstack = 0;
            for (int w = 0; w < lc; w++)
                if (l_val[w] == w_addr[0] &&
                    (l_addr[w] == vsp_in || l_addr[w] == vsp_in + 8))
                    from_vstack = 1;
            if (from_vstack) {
                snprintf(se->pattern, sizeof(se->pattern), "VM_STORE64");
                snprintf(se->class_name, sizeof(se->class_name), "memory");
            } else {
                pattern_ok = 0;
                snprintf(se->pattern, sizeof(se->pattern), "UNKNOWN");
                snprintf(se->class_name, sizeof(se->class_name), "other");
            }
        } else if (own_ret_hit) {
            snprintf(se->pattern, sizeof(se->pattern), "VMEXIT");
            snprintf(se->class_name, sizeof(se->class_name), "exit");
        } else if (wcnt == 0 && (vd > 1 || vd < -1)) {


            const char *bp = "VM_BRANCH_JMP";
            for (int w = 0; w < lc; w++) {
                if (l_addr[w] == ctx_in + 0x100) { bp = "VM_BRANCH_NE"; break; }
                if (l_addr[w] == ctx_in + 0x101) { bp = "VM_BRANCH_LT"; break; }
            }
            snprintf(se->pattern, sizeof(se->pattern), "%s", bp);
            snprintf(se->class_name, sizeof(se->class_name), "control-flow");
        } else if (wcnt == 0 && vd == 1 && sd == 0) {
            snprintf(se->pattern, sizeof(se->pattern), "REG_OP");
            snprintf(se->class_name, sizeof(se->class_name), "other");
        } else if (wcnt == 0 && sd != 0) {
            snprintf(se->pattern, sizeof(se->pattern), "ADD_VSP");
            snprintf(se->class_name, sizeof(se->class_name), "stack");
        } else if (wcnt == 0 && vd == 0) {
            snprintf(se->pattern, sizeof(se->pattern), "VMEXIT");
            snprintf(se->class_name, sizeof(se->class_name), "exit");
        } else {
            pattern_ok = 0;
            snprintf(se->pattern, sizeof(se->pattern), "UNKNOWN");
            snprintf(se->class_name, sizeof(se->class_name), "other");
        }


        int agrees = 1;
        if (pattern_ok) {
            if ((strcmp(se->pattern, "PUSH_IMM32") == 0 ||
                 strcmp(se->pattern, "PUSH_CTX") == 0 ||
                 strcmp(se->pattern, "VM_LOAD8") == 0) && !(sd == -8 && wcnt == 1))
                agrees = 0;
            if (strcmp(se->pattern, "POP_CTX") == 0 && !(sd == 8 && wcnt == 1))
                agrees = 0;
            if (strcmp(se->pattern, "VMEXIT") == 0 && !(wcnt == 0))
                agrees = 0;
        } else {
            agrees = 0;
        }
        se->matched = pattern_ok ? 1 : 0;
        if (agrees) agreed++;

        if (getenv("VMS_DEBUG8"))
            printf("[vms-out] rva=%llx -> %s (own_ret=%d)\n",
                   (unsigned long long)handler_rva, se->pattern, own_ret_hit);
        vmsx_free(S);
        out->handler_rva[out->count] = handler_rva;
        out->count++;
    }

    vms_replay_close(rp);
    out->matched = 0;
    for (int i = 0; i < out->count; i++)
        if (out->sem[i].matched) out->matched++;
    out->agreed_with_trace = agreed;
    out->total_instances = (int)h->count;
    return 1;
}

int vms_write_json(const VmSemanticsSet *s, const char *path)
{
    FILE *f = fopen(path, "w");
    if (!f) return 0;
    fprintf(f, "{\n");
    fprintf(f, "  \"handlers\": %d,\n", s ? s->count : 0);
    fprintf(f, "  \"matched\": %d,\n", s ? s->matched : 0);
    fprintf(f, "  \"agreed_with_trace\": %d,\n", s ? s->agreed_with_trace : 0);
    fprintf(f, "  \"total_instances\": %d,\n", s ? s->total_instances : 0);
    fprintf(f, "  \"matched_instances\": %lld,\n", s ? s->matched_instances : 0);
    fprintf(f, "  \"agreed_instances\": %lld,\n", s ? s->agreed_instances : 0);
    fprintf(f, "  \"per_handler\": [\n");
    if (s) {
        for (int i = 0; i < s->count; i++) {
            VmSemantics *se = &s->sem[i];
            fprintf(f,
                    "    {\"handler_rva\": \"0x%llX\", \"matched\": %s, "
                    "\"pattern\": \"%s\", \"class\": \"%s\", "
                    "\"vip_delta\": %d, \"vsp_delta\": %d, \"writes\": %d, "
                    "\"instances_voted\": %d, \"instances_total\": %d, "
                    "\"variants\": %d, "
                    "\"effects\": [",
                    (unsigned long long)s->handler_rva[i],
                    se->matched ? "true" : "false",
                    se->pattern, se->class_name,
                    se->vip_delta, se->vsp_delta, se->size,
                    se->instances_voted, se->instances_total,
                    se->variants);
            for (int e = 0; e < se->effect_count; e++) {
                fprintf(f, "%s\"", e ? ", " : "");
                vj_escape(f, se->effects[e]);
                fprintf(f, "\"");
            }
            fprintf(f, "], \"detail\": \"");
            vj_escape(f, se->detail);
            fprintf(f, "\"}%s\n", (i + 1 < s->count) ? "," : "");
        }
    }
    fprintf(f, "  ]\n");
    fprintf(f, "}\n");
    fclose(f);
    return 1;
}

/* ---- per-instance semantic effect extraction (VM-stack model atom) --------
   Replays ONE handler execution from the recorded state (the same replay
   machinery the aggregate poly classifier uses) and returns the full effect
   list plus the per-instance classification. The P2.5 stack-bytecode lifter
   chains these along the execution order to reconstruct the program. */
int vms_instance_sem(VmRecorder *r, VmsReplay *rp, VmModel *m,
                     VmHandlerExec *x, VmInstSem *out)
{
    if (!r || !rp || !m || !x || !out) return 0;
    memset(out, 0, sizeof(*out));

    VmSymState *S = vmsx_new(vms_replay_read, rp);
    if (!S) return 0;
    vms_replay_seek(rp, (DWORD64)x->insn_first);
    for (int g = 0; g < 16; g++)
        vmsx_set_reg64(S, g, x->entry_regs[g]);
    vmsx_set_eflags(S, x->entry_eflags);
    int call_boundary = 0, own_ret = 0;
    for (DWORD64 s = (DWORD64)x->insn_first;
         s < (DWORD64)(x->insn_first + x->insn_count) &&
         s < r->insn_count; s++) {
        VmTrInsn *t = &r->insns[s];
        int taken_dir = 0;
        VdecInsn di;
        memset(&di, 0, sizeof(di));
        if (vdec_decode_ex(t->bytes, t->len, &di, 0) && di.is_conditional) {
            /* ctrl is recorded in seq order: binary search this insn's entry */
            DWORD64 lo = 0, hi = r->ctrl_count;
            while (lo < hi) {
                DWORD64 mid = lo + (hi - lo) / 2;
                if (r->ctrl[mid].seq < s) lo = mid + 1;
                else hi = mid;
            }
            if (lo < r->ctrl_count && r->ctrl[lo].seq == s &&
                r->ctrl[lo].has_next) {
                DWORD64 fall = t->addr + (DWORD64)di.len;
                taken_dir = (r->ctrl[lo].next_addr != fall);
            }
        }
        vmsx_exec(S, t->bytes, t->len, t->addr, taken_dir);
        if (vmsx_stopped(S)) {
            const char *why = vmsx_stop_reason(S);
            if (strcmp(why, "ret replayed") == 0 ||
                strcmp(why, "call boundary") == 0) {
                if (strcmp(why, "call boundary") == 0) call_boundary = 1;
                else if (!call_boundary) own_ret = 1;
                vmsx_continue(S);
                if (vmsx_stopped(S)) break;
                continue;
            }
            break;
        }
    }

    /* collect the effect list (stores with journal-verified sizes + zones,
       loads with zones), same shape rules as poly_classify_instance */
    DWORD64 vsp = x->vsp_in;
    int wc = vmsx_write_count(S);
    if (wc > 16) wc = 16;
    DWORD64 w_addr[16], w_val[16];
    int w_sym[16];
    for (int i = 0; i < wc; i++)
        vmsx_write_at(S, i, &w_addr[i], &w_val[i], &w_sym[i]);
    int lc = vmsx_load_count(S);
    if (lc > VMIS_MAX_LD) lc = VMIS_MAX_LD;
    for (int i = 0; i < lc; i++) {
        vmsx_load_at(S, i, &out->ld_addr[i], &out->ld_val[i], &out->ld_sz[i]);
        out->ld_zone[i] = poly_zone(m, vsp, out->ld_addr[i]);
    }
    out->ld_n = lc;

    for (int i = 0; i < wc && out->st_n < VMIS_MAX_ST; i++) {
        int z = poly_zone(m, vsp, w_addr[i]);
        if (z == Z_SCRATCH) continue;   /* dispatch decrypt zone: not semantic */
        out->st_addr[out->st_n] = w_addr[i];
        out->st_val[out->st_n] = w_val[i];
        out->st_zone[out->st_n] = z;
        out->st_sz[out->st_n] = 8;
        for (DWORD64 wq = x->write_idx_first;
             wq < x->write_idx_last && wq < r->write_count; wq++) {
            if (r->writes[wq].addr == w_addr[i] && !r->writes[wq].partial) {
                out->st_sz[out->st_n] = r->writes[wq].size;
                break;
            }
        }
        out->st_n++;
    }

    /* per-instance classification with the same rules the aggregate uses */
    PolyVote pv;
    DWORD64 imm = 0;
    poly_classify_instance(m, x, S, call_boundary, own_ret, r, &pv, &imm);
    snprintf(out->pattern, sizeof(out->pattern), "%s", pv.pattern);
    snprintf(out->class_name, sizeof(out->class_name), "%s", pv.cls);
    out->vsp_delta = pv.vsp_delta;
    out->imm = (int64_t)imm;
    out->call_boundary = call_boundary;
    out->own_ret = own_ret;

    vmsx_free(S);
    out->ok = 1;
    return 1;
}

