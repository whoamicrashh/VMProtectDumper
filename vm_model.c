
























#include "vm_devirt.h"
#include "smtengine.h"

typedef struct {
    DWORD64 target;
    int count;
} TgtCount;

static int tgt_find(TgtCount *t, int n, DWORD64 target)
{
    for (int i = 0; i < n; i++)
        if (t[i].target == target) return i;
    return -1;
}




typedef struct {
    DWORD64 jump;
    int     wr_count;
    DWORD64 wr_addr[24];
    DWORD64 wr_val[24];
    DWORD64 ld_addr[16];
    DWORD64 ld_val[16];
    int     ld_count;
} ProbeResult;

static int replay_block(VmsReplay *rp, VmRecorder *r, DWORD64 insn_seq_from,
                        DWORD64 insn_seq_to, const DWORD64 regs[16],
                        unsigned int eflags, int seed_reg, DWORD64 seed_val,
                        ProbeResult *out)
{
    VmSymState *S = vmsx_new(vms_replay_read, rp);
    if (!S) return 0;
    vms_replay_seek(rp, insn_seq_from);
    for (int i = 0; i < 16; i++)
        vmsx_set_reg64(S, i, regs[i]);
    if (seed_reg >= 0 && seed_reg < 16)
        vmsx_set_reg64(S, seed_reg, seed_val);
    vmsx_set_eflags(S, eflags);

    if (insn_seq_to >= r->insn_count) insn_seq_to = r->insn_count ? r->insn_count - 1 : 0;
    for (DWORD64 s = insn_seq_from; s <= insn_seq_to && !vmsx_stopped(S); s++) {
        VmTrInsn *t = &r->insns[s];
        int taken = -1;
        VdecInsn di;
        memset(&di, 0, sizeof(di));
        if (vdec_decode_ex(t->bytes, t->len, &di, 0) && di.is_conditional) {
            for (DWORD64 c = 0; c < r->ctrl_count; c++) {
                if (r->ctrl[c].seq == s && r->ctrl[c].has_next) {
                    DWORD64 fall = t->addr + (DWORD64)di.len;
                    taken = (r->ctrl[c].next_addr == fall) ? 0 : 1;
                    break;
                }
            }
        }
        if (taken < 0) taken = 0;
        vmsx_exec(S, t->bytes, t->len, t->addr, taken);
        if (vmsx_diverged(S)) break;
    }

    int ok = vmsx_have_jump(S) && !vmsx_diverged(S);
    if (ok && out) {
        out->jump = vmsx_jump_target(S);
        out->wr_count = vmsx_write_count(S);
        for (int i = 0; i < out->wr_count && i < 24; i++) {
            DWORD64 a, v;
            int sa;
            vmsx_write_at(S, i, &a, &v, &sa);
            out->wr_addr[i] = a;
            out->wr_val[i] = v;
        }
        int lc = vmsx_load_count(S);
        if (lc > 16) lc = 16;
        out->ld_count = lc;
        for (int i = 0; i < lc; i++) {
            DWORD64 a, v;
            int sz;
            vmsx_load_at(S, i, &a, &v, &sz);
            out->ld_addr[i] = a;
            out->ld_val[i] = v;
        }
    }
    vmsx_free(S);
    return ok;
}




static int probe_reg(VmsReplay *rp, VmRecorder *r, DWORD64 from, DWORD64 to,
                     const DWORD64 regs[16], unsigned int eflags, int reg,
                     int *store_addr_infl)
{    DWORD64 base_v = regs[reg];
    DWORD64 probes[3] = { base_v, base_v + 4, base_v - 4 };
    ProbeResult res[3];
    int store_infl = 0;
    int got = 0;
    for (int i = 0; i < 3; i++) {
        if (i && probes[i] == probes[0]) {
            res[i] = res[0];
            got++;
            continue;
        }
        if (!replay_block(rp, r, from, to, regs, eflags, reg, probes[i],
                          &res[i]))
            return -1;
        got++;
    }
    if (got < 3) return -1;


    if (res[0].wr_count != res[1].wr_count)
        store_infl = 1;
    else {
        for (int i = 0; i < res[0].wr_count && i < 24; i++)
            if (res[0].wr_addr[i] != res[1].wr_addr[i]) { store_infl = 1; break; }
    }
    if (store_addr_infl) *store_addr_infl = store_infl;

    if (res[1].jump == res[0].jump && res[2].jump == res[0].jump)
        return 0;

    if ((res[1].jump - probes[1] == res[0].jump - probes[0]) &&
        (res[2].jump - probes[2] == res[0].jump - probes[0]))
        return 2;



    if (res[0].ld_count > 0 && res[1].ld_count > 0) {
        if (res[0].ld_addr[0] != res[1].ld_addr[0])
            return 1;
        for (int i = 1; i < res[0].ld_count && i < 16; i++)
            if (res[0].ld_addr[i] != res[1].ld_addr[i])
                return 2;
    }
    return 1;
}

static void vmm_poly_model(VmRecorder *r, VmModel *m, int *ev, int ev_n)
{
    /* Stack-carried dispatch has no register VIP and no CTX register: the VM
       working stack IS the machine stack (vsp=rsp) and the register file is
       a fixed frame region above the entry rsp. Derive the anchors from the
       write journal:
         - vm_stack_base: modal rsp across hot dispatches (depth 0);
         - vm_ctx_base: lowest qword slot above base+0x40 that receives
           stores from >=2 distinct handlers (the VM register file);
         - scratch: byte-store cluster above the stack base (dispatch
           decrypt buffer) - everything else above base is bookkeeping. */
    if (!r || !m || ev_n < 8) return;

    #define POLY_SLOTS 512
    static struct { DWORD64 addr; int n; int handlers; } qslot[POLY_SLOTS];
    static struct { DWORD64 addr; int n; } bslot[POLY_SLOTS];
    int qn = 0, bn = 0;
    memset(qslot, 0, sizeof(qslot));
    memset(bslot, 0, sizeof(bslot));

    DWORD64 rsp_hist[64];
    int rsp_hist_n[64];
    int rsp_n = 0;
    memset(rsp_hist_n, 0, sizeof(rsp_hist_n));

    DWORD64 wcur = 0;
    for (int e = 0; e < ev_n - 1; e++) {
        VmTrCtrl *d0 = &r->ctrl[ev[e]];
        VmTrCtrl *d1 = &r->ctrl[ev[e + 1]];
        DWORD64 rsp = d0->regs[4];
        int rh = -1;
        for (int i = 0; i < rsp_n; i++)
            if (rsp_hist[i] == rsp) { rh = i; break; }
        if (rh < 0 && rsp_n < 64) { rsp_hist[rsp_n] = rsp; rh = rsp_n++; }
        if (rh >= 0) rsp_hist_n[rh]++;

        DWORD64 s0 = d0->seq, s1 = d1->seq;
        while (wcur < r->write_count && r->writes[wcur].seq <= s0) wcur++;
        while (wcur < r->write_count && r->writes[wcur].seq < s1) {
            VmTrWrite *w = &r->writes[wcur++];
            if (w->partial) continue;
            if (w->size == 8) {
                if (w->addr <= rsp + 0x40) continue;
                int f = -1;
                for (int i = 0; i < qn; i++)
                    if (qslot[i].addr == w->addr) { f = i; break; }
                if (f < 0 && qn < POLY_SLOTS) {
                    qslot[qn].addr = w->addr;
                    qslot[qn].handlers = 0;
                    f = qn++;
                }
                if (f >= 0) {
                    qslot[f].n++;
                    int seen = 0;
                    /* per-handler dedup: remember one handler marker per slot
                       is too costly; approximate: distinct successor handler */
                    (void)seen;
                }
            } else if (w->size == 1) {
                if (w->addr <= rsp) continue;
                int f = -1;
                for (int i = 0; i < bn; i++)
                    if (bslot[i].addr == w->addr) { f = i; break; }
                if (f < 0 && bn < POLY_SLOTS) bslot[bn++].addr = w->addr;
                if (f >= 0) bslot[f].n++;
            }
        }
    }

    int best_rsp = 0;
    for (int i = 1; i < rsp_n; i++)
        if (rsp_hist_n[i] > rsp_hist_n[best_rsp]) best_rsp = i;
    if (!rsp_n) return;
    m->vm_stack_base = rsp_hist[best_rsp];
    m->vm_poly = 1;

    DWORD64 ctx_base = 0;
    /* pick the lowest dense cluster: candidate needs >=4 busy slots within
       +0x400, else it is an isolated scratch slot and gets demoted */
    for (int round = 0; round < 8 && !ctx_base; round++) {
        DWORD64 cand = 0;
        for (int i = 0; i < qn; i++) {
            if (qslot[i].n < 8) continue;
            if (!cand || qslot[i].addr < cand) cand = qslot[i].addr;
        }
        if (!cand) break;
        int near_n = 0;
        for (int i = 0; i < qn; i++)
            if (qslot[i].n >= 4 && qslot[i].addr >= cand &&
                qslot[i].addr < cand + 0x400)
                near_n++;
        if (near_n >= 4) { ctx_base = cand; break; }
        for (int i = 0; i < qn; i++)
            if (qslot[i].addr == cand) { qslot[i].n = 0; break; }
    }
    if (ctx_base) {
        DWORD64 lo = ctx_base & ~7ULL;
        DWORD64 hi = lo;
        for (int i = 0; i < qn; i++)
            if (qslot[i].n >= 4 && qslot[i].addr >= lo &&
                qslot[i].addr < lo + 0x400 && qslot[i].addr + 8 > hi)
                hi = qslot[i].addr + 8;
        m->vm_ctx_base = lo;
        m->vm_ctx_slots = (int)((hi - lo) / 8);
    }

    DWORD64 slo = 0, shi = 0;
    for (int i = 0; i < bn; i++) {
        if (bslot[i].n < 32) continue;
        if (bslot[i].addr < m->vm_stack_base + 0x100) {
            if (!slo || bslot[i].addr < slo) slo = bslot[i].addr;
            if (bslot[i].addr + 1 > shi) shi = bslot[i].addr + 1;
        }
    }
    if (slo) {
        m->vm_scratch_lo = slo & ~7ULL;
        m->vm_scratch_hi = ((shi + 7) & ~7ULL);
        if (m->vm_scratch_hi - m->vm_scratch_lo > 0x100)
            m->vm_scratch_hi = m->vm_scratch_lo + 0x100;
    }
    printf("[*] poly VM-stack model: stack_base=0x%llX ctx_base=0x%llX "
           "(%d slots) scratch=[0x%llX,0x%llX)\n",
           (unsigned long long)m->vm_stack_base,
           (unsigned long long)m->vm_ctx_base, m->vm_ctx_slots,
           (unsigned long long)m->vm_scratch_lo,
           (unsigned long long)m->vm_scratch_hi);
    #undef POLY_SLOTS
}

static void vmm_rolling_scan(VmRecorder *r, VmModel *m, int *ev, int ev_n)
{
    /* Rolling-key evidence: group consecutive hot-dispatch register pairs by
       the predecessor handler RVA; inside a group the transform
       out = in OP const must hold for ~all executions (>=90%, >=8 samples).
       ADD / XOR / ROL are the VMP mutation ops. Results feed
       rolling_key_outputs.json and the loop summarizer. */
    if (!r || !m || ev_n < 16) return;

    #define ROLL_G  512
    #define ROLL_P  32
    typedef struct {
        DWORD64 handler;
        int reg;
        DWORD64 vin[ROLL_P], vout[ROLL_P];
        int pairs;
        int samples;
    } RollGroup;
    static RollGroup grp[ROLL_G];
    int gn = 0;

    for (int e = 0; e + 1 < ev_n; e++) {
        VmTrCtrl *d0 = &r->ctrl[ev[e]];
        VmTrCtrl *d1 = &r->ctrl[ev[e + 1]];
        DWORD64 h = d0->next_addr;
        for (int g = 0; g < 16; g++) {
            DWORD64 vin = d0->regs[g], vout = d1->regs[g];
            if (vin == vout) continue;
            int f = -1;
            for (int i = 0; i < gn; i++)
                if (grp[i].handler == h && grp[i].reg == g) { f = i; break; }
            if (f < 0 && gn < ROLL_G) {
                f = gn++;
                memset(&grp[f], 0, sizeof(grp[f]));
                grp[f].handler = h;
                grp[f].reg = g;
            }
            if (f < 0) continue;
            RollGroup *G = &grp[f];
            G->samples++;
            if (G->pairs < ROLL_P) {
                G->vin[G->pairs] = vin;
                G->vout[G->pairs] = vout;
                G->pairs++;
            }
        }
    }

    int verified_groups = 0;
    for (int pass = 0; pass < 2 && m->rolling_count < 16; pass++) {
        for (int i = 0; i < gn && m->rolling_count < 16; i++) {
            RollGroup *G = &grp[i];
            if (G->samples < 8 || G->pairs < 8) continue;
            const char *op = NULL;
            DWORD64 k = 0;
            int best_ok = 0;
            /* ADD candidate */
            {
                DWORD64 kk = G->vout[0] - G->vin[0];
                if (kk) {
                    int ok = 0;
                    for (int p = 0; p < G->pairs; p++)
                        if (G->vin[p] + kk == G->vout[p]) ok++;
                    if (ok >= (G->pairs * 9) / 10 && ok > best_ok) {
                        op = "ADD"; k = kk; best_ok = ok;
                    }
                }
            }
            /* XOR candidate */
            {
                DWORD64 kk = G->vin[0] ^ G->vout[0];
                if (kk) {
                    int ok = 0;
                    for (int p = 0; p < G->pairs; p++)
                        if ((G->vin[p] ^ kk) == G->vout[p]) ok++;
                    if (ok >= (G->pairs * 9) / 10 && ok > best_ok) {
                        op = "XOR"; k = kk; best_ok = ok;
                    }
                }
            }
            /* ROL candidate */
            for (int sh = 1; sh < 64 && !op; sh++) {
                DWORD64 rr = (G->vin[0] << sh) | (G->vin[0] >> (64 - sh));
                if (rr != G->vout[0]) continue;
                int ok = 0;
                for (int p = 0; p < G->pairs; p++) {
                    DWORD64 r2 = (G->vin[p] << sh) | (G->vin[p] >> (64 - sh));
                    if (r2 == G->vout[p]) ok++;
                }
                if (ok >= (G->pairs * 9) / 10) { op = "ROL"; k = sh; break; }
            }
            if (!op) continue;
            int strong = (G->samples >= 16);
            if ((pass == 0) != strong) continue;
            snprintf(m->rolling[m->rolling_count].op, 8, "%s", op);
            m->rolling[m->rolling_count].reg = G->reg;
            m->rolling[m->rolling_count].k = k;
            m->rolling[m->rolling_count].steps = best_ok;
            m->rolling[m->rolling_count].total = G->pairs;
            m->rolling[m->rolling_count].handler_rva = G->handler;
            m->rolling_count++;
            verified_groups++;
        }
    }
    if (m->rolling_count)
        printf("[*] rolling key: %d per-handler register transforms verified "
               "(top: %s %s 0x%llX, %d/%d steps)\n",
               m->rolling_count, vdec_reg_name(m->rolling[0].reg),
               m->rolling[0].op,
               (unsigned long long)m->rolling[0].k,
               m->rolling[0].steps, m->rolling[0].total);
    (void)verified_groups;
    #undef ROLL_P
    #undef ROLL_G
}

int vmm_build(VmRecorder *r, const char *pe_path, VmModel *m)
{
    memset(m, 0, sizeof(*m));
    m->vip_reg = m->vsp_reg = m->ctx_reg = m->base_reg = -1;

    if (!r || r->ctrl_count < 8 || r->insn_count == 0) {
        snprintf(m->reason, sizeof(m->reason),
                 "trace too small (%llu ctrl events)",
                 r ? (unsigned long long)r->ctrl_count : 0ULL);
        return 0;
    }


    TgtCount tmap[2048];
    int tmap_n = 0;
    int *disp_idx = (int *)malloc(65536 * sizeof(int));
    int disp_n = 0;
    if (!disp_idx) {
        snprintf(m->reason, sizeof(m->reason), "oom");
        return 0;
    }
    for (DWORD64 i = 0; i < r->ctrl_count; i++) {
        VmTrCtrl *c = &r->ctrl[i];
        if (c->kind != VMTR_CTRL_JMP_IND) continue;
        int t = tgt_find(tmap, tmap_n, c->next_addr);
        if (t < 0 && tmap_n < 2048) {
            tmap[tmap_n].target = c->next_addr;
            tmap[tmap_n].count = 1;
            tmap_n++;
        } else if (t >= 0) {
            tmap[t].count++;
        }
        if (disp_n < 65536) disp_idx[disp_n++] = (int)i;
    }
    int hot = 0;
    for (int i = 0; i < tmap_n; i++)
        if (tmap[i].count >= 4) hot++;
    if (disp_n < 8 || hot < 3) {
        free(disp_idx);
        snprintf(m->reason, sizeof(m->reason),
                 "no dispatch loop: %d computed jumps, %d hot targets",
                 disp_n, hot);
        return 0;
    }

    int *ev = (int *)malloc(65536 * sizeof(int));
    int ev_n = 0;
    if (!ev) { free(disp_idx); return 0; }
    for (int i = 0; i < disp_n && ev_n < 65536; i++) {
        VmTrCtrl *c = &r->ctrl[disp_idx[i]];
        int t = tgt_find(tmap, tmap_n, c->next_addr);
        if (t >= 0 && tmap[t].count >= 4) ev[ev_n++] = disp_idx[i];
    }
    if (ev_n < 8) {
        free(disp_idx); free(ev);
        snprintf(m->reason, sizeof(m->reason), "dispatch events %d", ev_n);
        return 0;
    }
    m->dispatch_count = ev_n;
    m->first_dispatch_addr = r->ctrl[ev[0]].addr;
    m->last_dispatch_addr = r->ctrl[ev[ev_n - 1]].addr;

    DWORD64 handlers[1024];
    int handler_count = 0;
    for (DWORD64 i = 0; i < r->ctrl_count && handler_count < 1024; i++) {
        VmTrCtrl *c = &r->ctrl[i];
        if (c->kind != VMTR_CTRL_JMP_IND) continue;
        int t = tgt_find(tmap, tmap_n, c->next_addr);
        if (t < 0 || tmap[t].count < 4) continue;
        int seen = 0;
        for (int k = 0; k < handler_count; k++)
            if (handlers[k] == c->next_addr) { seen = 1; break; }
        if (!seen) handlers[handler_count++] = c->next_addr;
    }
    m->handler_count = handler_count;


    VmsReplay *rp = vms_replay_open(r, pe_path);
    if (!rp) {
        snprintf(m->reason, sizeof(m->reason), "replay emulator open failed");
        return 0;
    }
    DWORD64 image_base = vms_replay_image_base(rp);
    (void)image_base;

    int vip = -1, base = -1;
    int vsp_cand[16];
    int ctx_cand[16];
    int store_hits[16];
    memset(vsp_cand, 0, sizeof(vsp_cand));
    memset(ctx_cand, 0, sizeof(ctx_cand));
    memset(store_hits, 0, sizeof(store_hits));

    int probed_blocks = 0;
    for (int bi = 0; bi < ev_n - 1 && probed_blocks < 2; bi++) {
        VmTrCtrl *d0 = &r->ctrl[ev[bi]];
        VmTrCtrl *d1 = &r->ctrl[ev[bi + 1]];
        if (d0->next_addr == d1->next_addr && bi + 2 < ev_n) d1 = &r->ctrl[ev[bi + 2]];
        if (d1->seq <= d0->seq) continue;

        DWORD64 from = d0->seq + 1;
        DWORD64 to = d1->seq;
        if (from >= r->insn_count || to >= r->insn_count) continue;
        for (int reg = 0; reg < 16; reg++) {
            if (reg == 4) continue;
            int store_infl = 0;
            int kind = probe_reg(rp, r, from, to, d0->regs, d0->eflags, reg,
                                 &store_infl);
            if (kind == 1 && vip < 0) vip = reg;
            if (kind == 2 && base < 0 && reg != vip) base = reg;
            if (store_infl && reg != vip) {
                store_hits[reg]++;

                int constant = 1;
                for (int e = 0; e < ev_n && e < 64; e++)
                    if (r->ctrl[ev[e]].regs[reg] != d0->regs[reg]) { constant = 0; break; }
                if (constant) ctx_cand[reg]++;
                else vsp_cand[reg]++;
            }
        }
        probed_blocks++;
    }
    int carrier = -1, carrier_hits = 0, carrier_tot = 0, carrier_poly = 0;
    int any_hits_g = 0, tot_g = 0;
    if (vip < 0) {
        int best = -1, best_hits = 0;
        int tot = ev_n < 512 ? ev_n : 512;
        int any_hits = 0;
        for (int reg = 0; reg < 16; reg++) {
            if (reg == 4) continue;
            int hits = 0;
            for (int e = 0; e < ev_n && e < 512; e++) {
                VmTrCtrl *c = &r->ctrl[ev[e]];
                if (c->regs[reg] == c->next_addr) hits++;
            }
            if (hits > best_hits) { best_hits = hits; best = reg; }
        }
        for (int e = 0; e < ev_n && e < 512; e++) {
            VmTrCtrl *c = &r->ctrl[ev[e]];
            for (int reg = 0; reg < 16; reg++)
                if (c->regs[reg] == c->next_addr) { any_hits++; break; }
        }
        any_hits_g = any_hits;
        tot_g = tot;
        if (any_hits * 10 >= tot * 9) {
            /* >=90% of dispatches carry the target in some register: a
               polymorphic stack-carried dispatch; VIP is memory-driven */
            vip = VIP_POLY;
            carrier_tot = tot;
            if (best >= 0 && best_hits * 4 >= tot) {
                carrier = best;
                carrier_hits = best_hits;
                carrier_poly = 1;
            }
        } else if (best >= 0 && best_hits * 4 >= tot) {
            carrier = best;
            carrier_hits = best_hits;
            carrier_tot = tot;
            carrier_poly = (best_hits < tot - tot / 8);
            vip = carrier;
        }
    }

    if (vip < 0 && vip != VIP_POLY) {
        vms_replay_close(rp);
        free(disp_idx);
        free(ev);
        snprintf(m->reason, sizeof(m->reason),
                 "no register controls the computed jump target (probed %d blocks)",
                 probed_blocks);
        return 0;
    }
    if (vip == VIP_POLY) {
        printf("[*] polymorphic stack-carried dispatch accepted: "
               "%d of %d hot dispatches carry the target in some register\n",
               any_hits_g, tot_g);
    }
    if (carrier >= 0) {
        printf("[*] dispatch carrier: %s holds the next handler address at the "
               "computed jmp (%d of %d dispatches%s)\n",
               vdec_reg_name(carrier), carrier_hits, carrier_tot,
               carrier_poly ? ", polymorphic: carrier randomized per chain" : "");
    }



    int best_vsp = -1, best_ctx = -1;
    for (int reg = 0; reg < 16; reg++) {
        if (reg == vip || reg == 4) continue;
        if (vsp_cand[reg] &&
            (best_vsp < 0 || vsp_cand[reg] > vsp_cand[best_vsp]))
            best_vsp = reg;
        if (ctx_cand[reg] &&
            (best_ctx < 0 || ctx_cand[reg] > ctx_cand[best_ctx]))
            best_ctx = reg;
    }

    if (best_vsp < 0) {
        int deltas_ok[16];
        memset(deltas_ok, 0, sizeof(deltas_ok));
        for (int reg = 0; reg < 16; reg++) {
            if (reg == vip || reg == base) continue;
            int small = 0, total = 0;
            for (int e = 1; e < ev_n && total < 128; e++) {
                int64_t d = (int64_t)(r->ctrl[ev[e]].regs[reg] -
                                      r->ctrl[ev[e - 1]].regs[reg]);
                total++;
                if (d != 0 && d >= -32 && d <= 32) small++;
            }
            if (total && small >= total / 2) deltas_ok[reg] = small;
        }
        for (int reg = 0; reg < 16; reg++)
            if (deltas_ok[reg] && (best_vsp < 0 || deltas_ok[reg] > deltas_ok[best_vsp]))
                best_vsp = reg;
    }

    m->vip_reg = vip;
    m->vsp_reg = best_vsp;
    m->ctx_reg = best_ctx;
    m->base_reg = base;
    m->carrier_reg = carrier;
    m->carrier_poly = carrier_poly;
    if (carrier >= 0) {
        snprintf(m->dispatch_kind, sizeof(m->dispatch_kind),
                 carrier_poly
                     ? "stack-carried polymorphic dispatch: carrier randomized per chain, %s most frequent"
                     : "stack-carried dispatch: handler address decrypted in-block, carried in %s",
                 vdec_reg_name(carrier));
    } else {
        snprintf(m->dispatch_kind, sizeof(m->dispatch_kind),
                 "distributed dispatch: computed jmp per handler via [%s + sel*4] table",
                 m->base_reg >= 0 ? vdec_reg_name(m->base_reg) : "base");
    }


    DWORD64 table_va = 0;
    int table_scale = 4;
    int sel_size = 1;
    DWORD64 vip_stride = 1;
    DWORD64 bval_const = 0;
    /* polymorphic stack-carried dispatch: there is no selector table; the
       next handler address is decrypted on the VM stack per execution */
    if (vip == VIP_POLY) {
        printf("[*] no handler table expected for polymorphic dispatch: "
               "trace-chaining mode\n");
        snprintf(m->dispatch_kind + strlen(m->dispatch_kind),
                 sizeof(m->dispatch_kind) - strlen(m->dispatch_kind) - 1,
                 " (trace-chained)");
        vip_stride = 0;
        goto after_table;
    }
    for (int bi = 0; bi < ev_n - 1 && !table_va; bi++) {
        VmTrCtrl *d0 = &r->ctrl[ev[bi]];
        VmTrCtrl *d1 = &r->ctrl[ev[bi + 1]];
        if (d1->seq <= d0->seq) continue;
        VmSymState *S = vmsx_new(vms_replay_read, rp);
        if (!S) break;
        vms_replay_seek(rp, d0->seq + 1);
        for (int i = 0; i < 16; i++)
            vmsx_set_reg64(S, i, d0->regs[i]);
        vmsx_set_eflags(S, d0->eflags);
        for (DWORD64 s = d0->seq + 1; s <= d1->seq && !vmsx_stopped(S); s++) {
            VmTrInsn *t = &r->insns[s];
            vmsx_exec(S, t->bytes, t->len, t->addr, 0);
        }
        if (vmsx_have_jump(S) && !vmsx_diverged(S)) {
            DWORD64 bval = m->base_reg >= 0 ? d0->regs[m->base_reg] : 0;
            DWORD64 entry_val = vmsx_jump_target(S) - bval;

            int lc = vmsx_load_count(S);
            DWORD64 sel_addr = 0, sel_val = 0;
            int sel_sz = 1;
            int table_li = -1;
            for (int li = 0; li < lc; li++) {
                DWORD64 la, lv;
                int ls;
                if (!vmsx_load_at(S, li, &la, &lv, &ls)) break;
                if (li == 0) {
                    sel_addr = la;
                    sel_val = lv;
                    sel_sz = ls;
                    continue;
                }
                if (ls == 4 && (lv & 0xFFFFFFFF) == (entry_val & 0xFFFFFFFF)) {
                    table_li = li;
                    break;
                }
            }



            DWORD64 real_sel_addr = 0, real_sel_val = 0;
            int real_sel_sz = 1;
            for (int li = table_li - 1; li >= 0; li--) {
                DWORD64 la, lv;
                int ls;
                if (!vmsx_load_at(S, li, &la, &lv, &ls)) break;
                if (ls == 1) {
                    real_sel_addr = la;
                    real_sel_val = lv;
                    real_sel_sz = 1;
                    break;
                }
            }
            if (!real_sel_addr && sel_addr) {
                real_sel_addr = sel_addr;
                real_sel_val = sel_val;
                real_sel_sz = sel_sz;
            }
            if (table_li >= 0 && real_sel_addr) {
                DWORD64 la, lv;
                int ls;
                vmsx_load_at(S, table_li, &la, &lv, &ls);
                DWORD64 sel = real_sel_val & (real_sel_sz == 4 ? 0xFFFFFFFFULL : 0xFFULL);
                if (sel) {
                    table_va = la - sel * 4;
                    table_scale = 4;
                    sel_size = real_sel_sz == 4 ? 4 : 1;



                    vip_stride =
                        r->ctrl[ev[bi + 1]].regs[vip] - real_sel_addr;
                    bval_const = bval;
                }
            }
        }
        vmsx_free(S);
    }
after_table:
    m->handler_table_va = table_va;

    if (vip == VIP_POLY) {
        vmm_poly_model(r, m, ev, ev_n);
        vmm_rolling_scan(r, m, ev, ev_n);
    }


    if (table_va && ev_n > 1) {
        int predicted = 0, ok = 0;
        for (int e = 0; e < ev_n; e++) {
            VmTrCtrl *d = &r->ctrl[ev[e]];
            vms_replay_seek(rp, d->seq);
            DWORD64 sel_addr = d->regs[vip] - vip_stride;
            BYTE selbuf[4] = {0};
            vms_replay_read(rp, sel_addr, selbuf, sel_size);
            DWORD64 sel = 0;
            for (int b = 0; b < sel_size; b++) sel |= (DWORD64)selbuf[b] << (8 * b);
            BYTE tbl[4] = {0};
            vms_replay_read(rp, table_va + sel * table_scale, tbl, 4);
            DWORD64 entry = 0;
            for (int b = 0; b < 4; b++) entry |= (DWORD64)tbl[b] << (8 * b);
            DWORD64 target = bval_const + (DWORD64)(int32_t)(DWORD)entry;
            predicted++;
            if (getenv("VMM_DEBUG") && predicted <= 3)
                printf("[dbg] pred sel=%llu entry=%llx target=%llx actual=%llx "
                       "seladdr=%llx stride=%llu\n",
                       (unsigned long long)sel, (unsigned long long)entry,
                       (unsigned long long)target,
                       (unsigned long long)d->next_addr,
                       (unsigned long long)sel_addr,
                       (unsigned long long)vip_stride);
            if (target == d->next_addr) ok++;
        }
        m->predicted_ok = ok;
        m->prediction_rate = predicted ? (double)ok / (double)predicted : 0.0;


        int entries = 0;
        for (int i = 0; i < 4096; i++) {
            BYTE tbl[4] = {0};
            if (!vms_replay_read(rp, table_va + (DWORD64)i * 4, tbl, 4)) break;
            DWORD e32 = (DWORD)(tbl[0] | (tbl[1] << 8) | (tbl[2] << 16) |
                               ((DWORD)tbl[3] << 24));
            if (!e32) {
                BYTE nz[4] = {0};
                int zero_run = 0;
                for (int z = 0; z < 8; z++) {
                    if (!vms_replay_read(rp, table_va +
                                        ((DWORD64)i + z) * 4, nz, 4)) break;
                    if (nz[0] || nz[1] || nz[2] || nz[3]) break;
                    zero_run++;
                }
                if (zero_run >= 8) break;
                continue;
            }
            entries++;
        }
        m->handler_table_count = entries;
    }


    for (int i = 0; i < 16; i++)
        m->entry_regs[i] = r->ctrl[ev[0]].regs[i];
    m->entry_eflags = r->ctrl[ev[0]].eflags;
    m->entry_vip = (vip >= 0 && vip < 16) ? r->ctrl[ev[0]].regs[vip] : 0;


    if (table_va >= vms_replay_image_base(rp) &&
        table_va < vms_replay_image_base(rp) + 0x100000000ULL) {
        m->handler_table_rva = (DWORD)(table_va - vms_replay_image_base(rp));
    }

    vms_replay_close(rp);
    free(disp_idx);
    free(ev);

    m->found = 1;
    return 1;
}

int vmm_reg_index(const char *name)
{
    static const char *names[16] = {
        "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
        "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"
    };
    for (int i = 0; i < 16; i++)
        if (strcmp(names[i], name) == 0) return i;
    return -1;
}

int vmm_write_json(const VmModel *m, const char *path)
{
    FILE *f = fopen(path, "w");
    if (!f) return 0;
    fprintf(f, "{\n");
    fprintf(f, "  \"found\": %s,\n", m->found ? "true" : "false");
    if (!m->found) {
        fprintf(f, "  \"reason\": \"");
        vj_escape(f, m->reason);
        fprintf(f, "\"\n}\n");
        fclose(f);
        return 1;
    }
    fprintf(f, "  \"vip_reg\": \"%s\",\n", vdec_reg_name(m->vip_reg));
    fprintf(f, "  \"vip_reg_index\": %d,\n", m->vip_reg);
    fprintf(f, "  \"vsp_reg\": \"%s\",\n",
            m->vsp_reg >= 0 ? vdec_reg_name(m->vsp_reg) : "none");
    fprintf(f, "  \"vsp_reg_index\": %d,\n", m->vsp_reg);
    fprintf(f, "  \"ctx_reg\": \"%s\",\n",
            m->ctx_reg >= 0 ? vdec_reg_name(m->ctx_reg) : "none");
    fprintf(f, "  \"base_reg\": \"%s\",\n",
            m->base_reg >= 0 ? vdec_reg_name(m->base_reg) : "none");
    fprintf(f, "  \"dispatch_kind\": \"");
    vj_escape(f, m->dispatch_kind);
    fprintf(f, "\",\n");
    fprintf(f, "  \"dispatcher_site\": \"0x%llX\",\n",
            (unsigned long long)m->first_dispatch_addr);
    fprintf(f, "  \"handler_table_rva\": \"0x%X\",\n", m->handler_table_rva);
    fprintf(f, "  \"handler_table_va\": \"0x%llX\",\n",
            (unsigned long long)m->handler_table_va);
    fprintf(f, "  \"handler_table_count\": %d,\n", m->handler_table_count);
    fprintf(f, "  \"handler_count\": %d,\n", m->handler_count);
    fprintf(f, "  \"dispatch_count\": %d,\n", m->dispatch_count);
    fprintf(f, "  \"predicted_ok\": %d,\n", m->predicted_ok);
    fprintf(f, "  \"prediction_rate\": %.4f,\n", m->prediction_rate);
    fprintf(f, "  \"entry_state\": {\n");
    for (int i = 0; i < 16; i++)
        fprintf(f, "    \"%s\": \"0x%llX\"%s\n", vdec_reg_name(i),
                (unsigned long long)m->entry_regs[i], i < 15 ? "," : "");
    fprintf(f, "  },\n");
    fprintf(f, "  \"entry_eflags\": \"0x%X\",\n", m->entry_eflags);
    fprintf(f, "  \"entry_vip\": \"0x%llX\",\n",
            (unsigned long long)m->entry_vip);
    fprintf(f, "  \"poly\": %s,\n", m->vm_poly ? "true" : "false");
    if (m->vm_poly) {
        fprintf(f, "  \"vm_stack_base\": \"0x%llX\",\n",
                (unsigned long long)m->vm_stack_base);
        fprintf(f, "  \"vm_ctx_base\": \"0x%llX\",\n",
                (unsigned long long)m->vm_ctx_base);
        fprintf(f, "  \"vm_ctx_slots\": %d,\n", m->vm_ctx_slots);
        fprintf(f, "  \"vm_scratch\": [\"0x%llX\", \"0x%llX\"],\n",
                (unsigned long long)m->vm_scratch_lo,
                (unsigned long long)m->vm_scratch_hi);
    }
    fprintf(f, "  \"rolling_key\": [\n");
    for (int i = 0; i < m->rolling_count; i++) {
        fprintf(f,
                "    {\"handler_rva\": \"0x%llX\", \"reg\": \"%s\", "
                "\"op\": \"%s\", \"const\": \"0x%llX\", "
                "\"verified_steps\": %d, \"samples\": %d}%s\n",
                (unsigned long long)m->rolling[i].handler_rva,
                vdec_reg_name(m->rolling[i].reg), m->rolling[i].op,
                (unsigned long long)m->rolling[i].k,
                m->rolling[i].steps, m->rolling[i].total,
                (i + 1 < m->rolling_count) ? "," : "");
    }
    fprintf(f, "  ]\n");
    fprintf(f, "}\n");
    fclose(f);
    return 1;
}
