


























#include "vm_devirt.h"
#include "smtengine.h"

#ifdef VMP_UNICORN
#include <unicorn/unicorn.h>
#include <unicorn/x86.h>
#endif
#ifdef HAVE_Z3
#include <z3.h>
#endif
#include <time.h>

#define VMC_MAX_INPUT 64
#define VMC_MAX_PATH  256
#define VMC_MAX_CAND  512

#ifdef VMP_UNICORN

typedef struct {
    DWORD64 addr;      /* the machine jcc VA to flip */
    int occurrence;    /* which execution of that VA */
    unsigned set_bits;   /* EFLAGS bits to set so the jcc goes the other way */
    unsigned clear_bits; /* EFLAGS bits to clear */
    DWORD64 force_to;  /* the recorded other side (for the journal / notes) */
} FrFlip;

/* x86 EFLAGS bit masks */
#define VMC_EF_CF 0x001u
#define VMC_EF_PF 0x004u
#define VMC_EF_ZF 0x040u
#define VMC_EF_SF 0x080u
#define VMC_EF_OF 0x800u

/* force-TAKEN masks per condition-code nibble (cc^1 = force not-taken) */
static const unsigned vmc_cc_set[16] = {
    VMC_EF_OF, 0,          VMC_EF_CF, 0,          VMC_EF_ZF, 0,
    VMC_EF_CF | VMC_EF_ZF, 0,
    VMC_EF_SF, 0,          VMC_EF_PF, 0,          VMC_EF_SF, 0,
    VMC_EF_ZF, 0
};
static const unsigned vmc_cc_clr[16] = {
    0, VMC_EF_OF,
    0, VMC_EF_CF,
    0, VMC_EF_ZF,
    0, VMC_EF_CF | VMC_EF_ZF,
    0, VMC_EF_SF,
    0, VMC_EF_PF,
    VMC_EF_OF, VMC_EF_SF | VMC_EF_OF,
    VMC_EF_SF | VMC_EF_OF, VMC_EF_ZF | VMC_EF_SF | VMC_EF_OF
};

static void vmc_jcc_masks(int cc, int want_taken, unsigned *setb,
                          unsigned *clr)
{
    int eff = want_taken ? (cc & 15) : ((cc ^ 1) & 15);
    *setb = vmc_cc_set[eff];
    *clr = vmc_cc_clr[eff];
}

typedef struct {
    DWORD64 addr;
    int occurrence;
    DWORD64 invert_to;
    int pending;
    int count_all;    /* 1: count EVERY write to addr (inventory forks:
                         the occurrence base is the journal's write count);
                         0: skip writes whose value equals invert_to */
} Watch;

typedef struct {
    VmpEmulator *e;
    uc_engine *uc;
    VmRecorder *rec;
    uc_hook h_code, h_wr;
    Watch watch;
    FrFlip flip;
    int flip_seen;
    int flip_issued;    /* the jcc flip fired in this fork */
    int watch_hits;
    int watch_armed;
    DWORD64 insn_count;
    DWORD64 insn_cap;
    int budget_hit;
} ForkRun;

static void fr_hook_code(uc_engine *uc, DWORD64 address, uint32_t size, void *ud)
{
    (void)address; (void)size;
    ForkRun *fr = (ForkRun *)ud;
    fr->insn_count++;
    if (fr->flip.addr && address == fr->flip.addr) {
        fr->flip_seen++;
        if (fr->flip_seen >= fr->flip.occurrence) {
            /* flip the machine conditional by steering EFLAGS right before
               it executes - the jcc then branches the other way naturally
               (no RIP rewrite inside the hook: that corrupts unicorn's
               translation state) */
            uint32_t ef = 0;
            uc_reg_read(uc, UC_X86_REG_EFLAGS, &ef);
            ef |= fr->flip.set_bits;
            ef &= ~fr->flip.clear_bits;
            uc_reg_write(uc, UC_X86_REG_EFLAGS, &ef);
            fr->flip.addr = 0;   /* one-shot */
            fr->flip_issued = 1;
            fr->watch_hits++;
        }
    }
    if (fr->watch.pending) {
        BYTE v8 = (BYTE)(fr->watch.invert_to & 0xFF);
        uc_mem_write(uc, fr->watch.addr, &v8, 1);
        fr->watch.pending = 0;
        fr->watch_hits++;
    }
    if (fr->insn_count > fr->insn_cap) {
        fr->budget_hit = 1;
        uc_emu_stop(uc);
    }
}

static void fr_hook_write(uc_engine *uc, uc_mem_type type, DWORD64 address,
                          int size, DWORD64 value, void *ud)
{
    (void)uc; (void)type;
    ForkRun *fr = (ForkRun *)ud;
    if (!fr->watch.addr || address != fr->watch.addr || size != 1) return;
    if (!fr->watch.count_all && value == fr->watch.invert_to) return;
    fr->watch.occurrence--;
    if (fr->watch.occurrence == 0) fr->watch.pending = 1;
}

static int fr_start(const char *pe_path, VmRecorder *lin, DWORD64 entry_addr,
                    const BYTE *input_patch, DWORD64 input_va,
                    int patch_len, Watch *watch, DWORD64 insn_cap,
                    const FrFlip *flip,
                    ForkRun *fr)
{
    memset(fr, 0, sizeof(*fr));
    fr->e = vmp_emu_create(pe_path, (DWORD64)(lin && lin->run_max_steps
                                       ? lin->run_max_steps : 10000000));
    if (!fr->e) return 0;
    /* A fork of a live-recorded run must start from the same decrypted
       snapshot (the on-disk file image is still encrypted). */
    if (lin && lin->live_dump_path[0]) {
        if (!vmp_snapshot_load(fr->e, lin->live_dump_path,
                               lin->live_sidecar_path[0]
                                   ? lin->live_sidecar_path : NULL, NULL)) {
            if (getenv("VMC_DEBUG"))
                printf("[vmc] fork: live snapshot load failed\n");
        }
        if (lin->run_stack_path[0] && lin->run_stack_limit)
            vmp_snapshot_stack_load(fr->e, lin->run_stack_path,
                                    lin->run_stack_limit);
    }
    fr->uc = (uc_engine *)vmp_emu_uc_handle(fr->e);
    if (!fr->uc) { vmp_emu_destroy(fr->e); return 0; }
    if (patch_len > 0 && input_va)
        uc_mem_write(fr->uc, input_va, input_patch, (size_t)patch_len);
    fr->rec = vmtr_attach(fr->e, insn_cap, 2000000, 400000);
    if (!fr->rec) { vmp_emu_destroy(fr->e); return 0; }
    /* the fork trace must remember its live origin, otherwise the merge
       stage (vms_analyze on the fork) rebuilds the emulator from the
       still-encrypted file image and the analysis is garbage */
    if (lin) {
        snprintf(fr->rec->live_dump_path, sizeof(fr->rec->live_dump_path),
                 "%s", lin->live_dump_path);
        snprintf(fr->rec->live_sidecar_path, sizeof(fr->rec->live_sidecar_path),
                 "%s", lin->live_sidecar_path);
        snprintf(fr->rec->run_stack_path, sizeof(fr->rec->run_stack_path),
                 "%s", lin->run_stack_path);
        fr->rec->run_stack_limit = lin->run_stack_limit;
        fr->rec->run_entry_va = lin->run_entry_va;
        fr->rec->run_max_steps = lin->run_max_steps;
    }
    fr->insn_cap = insn_cap;
    if (watch) fr->watch = *watch;
    if (flip && flip->addr) fr->flip = *flip;
    uc_hook_add(fr->uc, &fr->h_code, UC_HOOK_CODE, fr_hook_code, fr, 1, 0);
    uc_hook_add(fr->uc, &fr->h_wr, UC_HOOK_MEM_WRITE, fr_hook_write, fr, 1, 0);
    /* reproduce the linear run exactly: same entry, same register context */
    if (lin && lin->run_ctx && lin->run_ctx_regs[16]) {
        vmp_emu_set_regs(fr->e, lin->run_ctx_regs);
        vmp_emu_run_ctx(fr->e, lin->run_ctx_regs[16], 30);
    } else if (lin && lin->run_use_args) {
        vmp_emu_run_args(fr->e, entry_addr, 30,
                         lin->run_args[0], lin->run_args[1],
                         lin->run_args[2], lin->run_args[3], lin->run_flags);
    } else {
        vmp_emu_run(fr->e, entry_addr, 30);
    }
    return 1;
}

static void fr_end(ForkRun *fr)
{
    vmtr_detach(fr->rec);
    vmp_emu_destroy(fr->e);
}



typedef struct {
    DWORD64 addrs[131072];
    int addrs_n;
    DWORD64 branches[8192];
    int branches_n;
    DWORD64 handlers[4096];
    int handlers_n;
    DWORD64 h_lo, h_hi;   /* handler-region filter for cov_add_handler */
} Coverage;

static void cov_add_addr(Coverage *c, DWORD64 a)
{
    for (int i = 0; i < c->addrs_n; i++)
        if (c->addrs[i] == a) return;
    if (c->addrs_n < 131072) c->addrs[c->addrs_n++] = a;
}

static void cov_add_branch(Coverage *c, DWORD64 addr, int taken)
{
    DWORD64 k = (addr << 1) | (taken ? 1 : 0);
    for (int i = 0; i < c->branches_n; i++)
        if (c->branches[i] == k) return;
    if (c->branches_n < 8192) c->branches[c->branches_n++] = k;
}

static int cov_has_branch(Coverage *c, DWORD64 addr, int taken)
{
    DWORD64 k = (addr << 1) | (taken ? 1 : 0);
    for (int i = 0; i < c->branches_n; i++)
        if (c->branches[i] == k) return 1;
    return 0;
}

static void cov_add_handler(Coverage *c, DWORD64 h)
{
    if (h < c->h_lo || h >= c->h_hi) return;
    for (int i = 0; i < c->handlers_n; i++)
        if (c->handlers[i] == h) return;
    if (c->handlers_n < 4096) c->handlers[c->handlers_n++] = h;
}



typedef struct {
    int      kind;
    DWORD64  insn_addr;
    int      taken;
    int      depth;

    void    *cond_ast[VMC_MAX_PATH];
    int      cond_n;

    DWORD64  wp_addr;
    int      wp_occurrence;
    DWORD64  wp_invert_to;
    DWORD64  branch_rva;   /* kind 2/3: the inventory branch handler flipped */
    /* kind 3: flip the machine conditional inside the branch handler */
    DWORD64  cond_addr;   /* inventory byte-slot condition (0 = eflags) */
    DWORD64  jcc_va;
    int      jcc_occurrence;
    DWORD64  jcc_force_to;
    unsigned jcc_set_bits;    /* EFLAGS mask steering the jcc the other way */
    unsigned jcc_clear_bits;
} Cand;

typedef struct {
    Cand  cands[VMC_MAX_CAND];
    int   n;
    int   path_n;
    void *path[VMC_MAX_PATH];
} CandList;

static int cb_branch(void *ud, void *cond_ast, DWORD64 addr, int taken)
{
    CandList *cl = (CandList *)ud;
    if (getenv("VMC_DEBUG"))
        printf("[vmc-cb] addr=%llx taken=%d symbolic=%d n=%d\n",
               (unsigned long long)addr, taken, cond_ast ? 1 : 0, cl->n);
    if (!cond_ast) return 0;
    if (cl->n < VMC_MAX_CAND) {
        Cand *c = &cl->cands[cl->n++];
        memset(c, 0, sizeof(*c));
        c->kind = 0;
        c->insn_addr = addr;
        c->taken = taken;
        c->depth = cl->path_n;
        for (int i = 0; i < cl->path_n && i < VMC_MAX_PATH - 1; i++)
            c->cond_ast[i] = cl->path[i];
        c->cond_ast[cl->path_n] = cond_ast;
        c->cond_n = cl->path_n + 1;
    }

    return 0;
}

#endif



int vmc_run(const char *pe_path, VmRecorder *lin, VmModel *m,
            DWORD64 input_va, DWORD64 input_len,
            int max_forks, int max_depth, DWORD64 insn_budget, int time_s,
            VmBranchInventory *branches, VmConcolicResult *out)
{
    memset(out, 0, sizeof(*out));
    out->input_va = input_va;
    out->input_len = input_len;
#ifdef VMP_UNICORN
    if (!m || !m->found || !lin || !lin->ctrl_count) {
        snprintf(out->error, sizeof(out->error),
                 "no VM model or linear trace (%s)",
                 m ? m->reason : "null");
        return 0;
    }
    time_t t0 = time(NULL);


    DWORD64 entry_addr = lin->run_entry_va;
    if (!entry_addr) {
        for (int i = 0; i < (int)lin->ctrl_count; i++) {
            VmTrCtrl *c = &lin->ctrl[i];
            if (c->kind == VMTR_CTRL_JMP_IND) break;
            if (c->kind == VMTR_CTRL_CALL && c->has_next) {
                entry_addr = c->addr;
                break;
            }
        }
    }
    if (!entry_addr) {
        snprintf(out->error, sizeof(out->error),
                 "VM entry not found (no run_entry_va, no entry call)");
        return 0;
    }


    DWORD64 vm_lo = m->first_dispatch_addr, vm_hi = m->last_dispatch_addr;
    for (DWORD64 i = 0; i < lin->ctrl_count; i++) {
        VmTrCtrl *c = &lin->ctrl[i];
        if (c->kind != VMTR_CTRL_JMP_IND || !c->has_next) continue;
        if (c->next_addr < vm_lo) vm_lo = c->next_addr;
        if (c->next_addr > vm_hi) vm_hi = c->next_addr;
    }
    vm_lo &= ~0xFFFFULL;
    vm_hi = (vm_hi + 0xFFFFULL) & ~0xFFFFULL;


    Coverage cov;
    memset(&cov, 0, sizeof(cov));
    Coverage cov_lin;
    memset(&cov_lin, 0, sizeof(cov_lin));
    /* track only dispatch targets inside the handler region — a corrupted
       fork that jumps outside the image must not count as a "new handler" */
    cov.h_lo = vm_lo;
    cov.h_hi = vm_hi;
    cov_lin.h_lo = vm_lo;
    cov_lin.h_hi = vm_hi;
    for (DWORD64 s = 0; s < lin->insn_count; s++)
        if (lin->insns[s].addr >= vm_lo && lin->insns[s].addr < vm_hi) {
            cov_add_addr(&cov, lin->insns[s].addr);
            cov_add_addr(&cov_lin, lin->insns[s].addr);
        }
    for (DWORD64 i = 0; i < lin->ctrl_count; i++) {
        VmTrCtrl *c = &lin->ctrl[i];
        if (c->kind == VMTR_CTRL_JMP_IND && c->has_next) {
            cov_add_handler(&cov, c->next_addr);
            cov_add_handler(&cov_lin, c->next_addr);
        }
        if (c->kind == VMTR_CTRL_JCC && c->has_next &&
            c->addr >= vm_lo && c->addr < vm_hi) {
            VdecInsn di;
            memset(&di, 0, sizeof(di));
            if (c->seq < lin->insn_count &&
                vdec_decode_ex(lin->insns[c->seq].bytes,
                               lin->insns[c->seq].len, &di, 0)) {
                DWORD64 fall = c->addr + (DWORD64)di.len;
                cov_add_branch(&cov, c->addr, c->next_addr != fall);
                cov_add_branch(&cov_lin, c->addr, c->next_addr != fall);
            }
        }
    }
    out->blocks_linear = (DWORD64)cov_lin.addrs_n;
    out->handler_ids_linear = (DWORD64)cov_lin.handlers_n;


    struct Task {
        BYTE input[VMC_MAX_INPUT];
        int input_len;
        Watch watch;
        int depth;
        /* provenance for the P2.5 fork merge (filled from the candidate) */
        int      cand_kind;
        DWORD64  cand_branch_rva;
        DWORD64  cand_cond_addr;
        int      cand_occurrence;
        DWORD64  cand_invert_to;
        FrFlip   flip;             /* kind 3 */
    };
    static struct Task tasks[256];
    int task_n = 0;
    BYTE input_orig[VMC_MAX_INPUT] = {0};
    int have_input = 0;
    {
        VmpEmulator *e0 = vmp_emu_create(pe_path, 10000000);
        if (e0) {
            if (input_va && input_len <= VMC_MAX_INPUT &&
                vmp_emu_read_mem(e0, input_va, input_orig, (size_t)input_len))
                have_input = 1;
            vmp_emu_destroy(e0);
        }
    }

    int forks = 0;
    int z3_queries = 0, z3_sat = 0, z3_unsat = 0;



    VmsReplay *rp = vms_replay_open(lin, pe_path);



#ifdef HAVE_Z3
    Z3_config zcfg = Z3_mk_config();
    Z3_context zctx = Z3_mk_context(zcfg);
    Z3_del_config(zcfg);
    Z3_sort bv8 = Z3_mk_bv_sort(zctx, 8);
#else
    void *zctx = NULL;
    void *bv8 = NULL;
#endif



    CandList cl;
    memset(&cl, 0, sizeof(cl));

    {
        VmSymState *S = vmsx_new_ctx(vms_replay_read, rp,
#ifdef HAVE_Z3
                                     zctx
#else
                                     NULL
#endif
        );
        if (S) {
            vms_replay_seek(rp, 0);
            for (int g = 0; g < 16; g++)
                vmsx_set_reg64(S, g, lin->ctrl_count ? lin->ctrl[0].regs[g] : 0);
            if (lin->ctrl_count)
                vmsx_set_eflags(S, lin->ctrl[0].eflags);
            if (have_input && vmsx_z3_active()) {
                for (int b = 0; b < (int)input_len; b++) {
                    char name[32];
                    snprintf(name, sizeof(name), "in_%d", b);
                    vmsx_seed_mem_byte(S, input_va + (DWORD64)b, name);
                }
            }
            vmsx_set_branch_cb(S, (void *)cb_branch, &cl);
            DWORD64 from = lin->ctrl_count ? lin->ctrl[0].seq + 1 : 0;
            for (DWORD64 s = from; s < lin->insn_count; s++) {
                VmTrInsn *t = &lin->insns[s];
                if (t->addr < vm_lo || t->addr >= vm_hi) continue;
                int taken = 0;
                VdecInsn di;
                memset(&di, 0, sizeof(di));
                if (vdec_decode_ex(t->bytes, t->len, &di, 0) && di.is_conditional) {
                    for (DWORD64 k = 0; k < lin->ctrl_count; k++) {
                        if (lin->ctrl[k].seq == s && lin->ctrl[k].has_next) {
                            DWORD64 fallthrough = t->addr + (DWORD64)di.len;
                            taken = (lin->ctrl[k].next_addr != fallthrough);
                            break;
                        }
                    }
                }
                vmsx_exec(S, t->bytes, t->len, t->addr, taken);
                if (getenv("VMC_DEBUG2") && s < 180120)
                    printf("[vmc-ex] s=%llu addr=%llx stopped=%d reason=%s\n",
                           (unsigned long long)s,
                           (unsigned long long)t->addr,
                           vmsx_stopped(S), vmsx_stop_reason(S));
                if (getenv("VMC_DEBUG4") && s < 190000)
                    printf("[vmc-insn] s=%llu addr=%llx rsi=%llx/%d rdi=%llx/%d "
                           "r14=%llx/%d r15=%llx/%d stopped=%d %s\n",
                           (unsigned long long)s,
                           (unsigned long long)t->addr,
                           (unsigned long long)vmsx_reg64(S, 6),
                           vmsx_reg_sym(S, 6),
                           (unsigned long long)vmsx_reg64(S, 7),
                           vmsx_reg_sym(S, 7),
                           (unsigned long long)vmsx_reg64(S, 14),
                           vmsx_reg_sym(S, 14),
                           (unsigned long long)vmsx_reg64(S, 15),
                           vmsx_reg_sym(S, 15),
                           vmsx_stopped(S), vmsx_stop_reason(S));
                if (vmsx_concolic_stopped(S)) break;
                if (vmsx_stopped(S)) {
                    vmsx_continue(S);
                    if (vmsx_stopped(S)) break;
                }
            }

            vmsx_free(S);
        }
    }



    {
        VmSymState *S = vmsx_new(vms_replay_read, rp);
        if (S) {
            vms_replay_seek(rp, 0);
            for (int g = 0; g < 16; g++)
                vmsx_set_reg64(S, g, lin->ctrl_count ? lin->ctrl[0].regs[g] : 0);
            if (lin->ctrl_count) vmsx_set_eflags(S, lin->ctrl[0].eflags);
            DWORD64 from = lin->ctrl_count ? lin->ctrl[0].seq + 1 : 0;
            DWORD64 last_store_addr = 0, last_store_val = 0;
            int occ = 0;
            int prev_wc = 0;
            for (DWORD64 s = from; s < lin->insn_count; s++) {
                VmTrInsn *t = &lin->insns[s];
                if (t->addr < vm_lo || t->addr >= vm_hi) continue;
                int taken = 0;
                VdecInsn di;
                memset(&di, 0, sizeof(di));
                if (vdec_decode_ex(t->bytes, t->len, &di, 0) && di.is_conditional) {
                    for (DWORD64 k = 0; k < lin->ctrl_count; k++) {
                        if (lin->ctrl[k].seq == s && lin->ctrl[k].has_next) {
                            DWORD64 fallthrough = t->addr + (DWORD64)di.len;
                            taken = (lin->ctrl[k].next_addr != fallthrough);
                            break;
                        }
                    }
                    if (cl.n < VMC_MAX_CAND && last_store_addr) {
                        Cand *c = &cl.cands[cl.n++];
                        memset(c, 0, sizeof(*c));
                        c->kind = 1;
                        c->insn_addr = t->addr;
                        c->taken = taken;
                        c->depth = 0;
                        c->wp_addr = last_store_addr;
                        c->wp_occurrence = occ;
                        c->wp_invert_to = last_store_val ^ 1;
                    }
                }
                vmsx_exec(S, t->bytes, t->len, t->addr, taken);
                if (vmsx_stopped(S)) {
                    vmsx_continue(S);
                    if (vmsx_stopped(S)) break;
                }

                int wc = vmsx_write_count(S);
                if (wc > prev_wc) {
                    DWORD64 a, v;
                    int sa;
                    if (vmsx_write_at(S, wc - 1, &a, &v, &sa) && !sa &&
                        (v & ~1ULL) == 0) {
                        if (a == last_store_addr) occ++;
                        else { last_store_addr = a; occ = 1; }
                        last_store_val = v;
                    }
                    prev_wc = wc;
                }
                if (vmsx_stopped(S)) break;
            }
            vmsx_free(S);
        }
    }
    vms_replay_close(rp);
    if (getenv("VMC_DEBUG")) {
        int ka = 0, kb = 0;
        for (int i = 0; i < cl.n; i++)
            (cl.cands[i].kind == 0) ? ka++ : kb++;
        printf("[vmc] cands=%d (A=symbolic %d, B=watchpoint %d)\n",
               cl.n, ka, kb);
    }

    /* C) candidates from the branch inventory: for every proven poly-VM
       branch (byte-slot condition with a (value -> successor) map), one fork
       per observed successor patches the byte write that steers the branch
       so the other side executes. This is the stack-variant forking path:
       no selector table and no symbolic input region needed. */
    int kc = 0;
    if (branches) {
        for (int bi = 0; bi < branches->count && cl.n < VMC_MAX_CAND; bi++) {
            VmBranchInfo *b = &branches->br[bi];
            if (!b->is_branch || b->cond_kind != 0) continue;
            if (!b->cond_addr) continue;
            int succ_seen = 0;
            for (int s = 0; s < VMB_MAX_SUCC; s++) {
                if (!b->succ[s].count) continue;
                succ_seen++;
                if (cl.n >= VMC_MAX_CAND) break;
                Cand *c = &cl.cands[cl.n++];
                memset(c, 0, sizeof(*c));
                c->kind = 2;
                c->insn_addr = b->cond_addr;
                c->taken = 1;
                c->depth = 1;
                c->wp_addr = b->cond_addr;
                c->wp_occurrence = b->succ[s].wp_occurrence;
                c->wp_invert_to = b->succ[s].wp_invert_to;
                c->branch_rva = b->handler_rva;
                kc++;
            }
            (void)succ_seen;
        }
    }
    out->branch_forks = kc;
    if (getenv("VMC_DEBUG"))
        printf("[vmc] C=inventory %d (proven branches %d)\n",
               kc, branches ? branches->proven_branches : 0);

    /* D) machine-jcc flip candidates (kind 3): the condition slots of this
       VM carry ENCRYPTED next-selector bytes - patching them to other
       recorded values lands on garbage because the dispatch decrypt uses
       the per-iteration key. The honest flip is the machine conditional
       INSIDE the branch handler: at its recorded instance, force the jcc
       to the side the linear run did not take; the fork then executes the
       real other path of the VM program. */
    int kj = 0;
    if (branches && lin->ctrl_count) {
        /* dispatch chain windows from the linear ctrl journal */
        static int keep_d[16384];
        int keep_n = 0;
        for (DWORD64 i = 0; i < lin->ctrl_count && keep_n < 16384; i++) {
            VmTrCtrl *c = &lin->ctrl[i];
            if (c->kind == VMTR_CTRL_JMP_IND && c->has_next)
                keep_d[keep_n++] = (int)i;
        }
        /* up to VMC_JCC_ROUNDS instances of each branch handler, taken in
           round-robin order so every proven branch gets its first-instance
           flip before any branch gets a second one */
#define VMC_JCC_ROUNDS 3
        int made_round[256];
        memset(made_round, 0, sizeof(made_round));
        for (int round = 0; round < VMC_JCC_ROUNDS; round++) {
        for (int bi = 0; bi < branches->count && bi < 256 &&
                        cl.n < VMC_MAX_CAND; bi++) {
            VmBranchInfo *b = &branches->br[bi];
            if (!b->is_branch) continue;
            int made = 0;
            int seen_inst = 0;
            for (int k = 0; k + 1 < keep_n && !made; k++) {
                if (lin->ctrl[keep_d[k]].next_addr != b->handler_rva)
                    continue;
                seen_inst++;
                if (seen_inst < round + 1) continue;   /* earlier rounds' instance */
                DWORD64 s0 = lin->ctrl[keep_d[k]].seq;
                DWORD64 s1 = lin->ctrl[keep_d[k + 1]].seq;
                for (DWORD64 c = 0; c < lin->ctrl_count && !made; c++) {
                    VmTrCtrl *jc = &lin->ctrl[c];
                    if (jc->kind != VMTR_CTRL_JCC || !jc->has_next) continue;
                    if (jc->seq <= s0 || jc->seq >= s1) continue;
                    if (jc->addr < vm_lo || jc->addr >= vm_hi) continue;
                    /* occurrence of this jcc VA up to this execution */
                    int occ = 0;
                    for (DWORD64 q = 0; q < lin->ctrl_count; q++)
                        if (lin->ctrl[q].addr == jc->addr &&
                            lin->ctrl[q].seq <= jc->seq)
                            occ++;
                    VdecInsn di;
                    memset(&di, 0, sizeof(di));
                    if (jc->seq < lin->insn_count &&
                        vdec_decode_ex(lin->insns[jc->seq].bytes,
                                       lin->insns[jc->seq].len, &di, 0) &&
                        di.op_count >= 1 && di.ops[0].type == VDEC_T_IMM) {
                        DWORD64 taken = jc->addr + (DWORD64)di.len +
                            (DWORD64)(int64_t)(int32_t)(DWORD)di.ops[0].imm;
                        DWORD64 fall = jc->addr + (DWORD64)di.len;
                        DWORD64 other = (jc->next_addr == fall) ? taken : fall;
                        int lin_taken = (jc->next_addr != fall);
                        /* condition-code nibble from the raw opcode */
                        BYTE jbytes[16];
                        int jblen = lin->insns[jc->seq].len;
                        if (jblen > 15) jblen = 15;
                        memcpy(jbytes, lin->insns[jc->seq].bytes,
                               (size_t)jblen);
                        int ccn = (jbytes[0] == 0x0F && jblen >= 2)
                                    ? (jbytes[1] & 0x0F) : (jbytes[0] & 0x0F);
                        unsigned setb = 0, clrb = 0;
                        vmc_jcc_masks(ccn, !lin_taken, &setb, &clrb);
                        Cand *cnd = &cl.cands[cl.n++];
                        if (cl.n <= VMC_MAX_CAND) {
                            memset(cnd, 0, sizeof(*cnd));
                            cnd->kind = 3;
                            cnd->insn_addr = jc->addr;
                            cnd->taken = lin_taken;
                            cnd->depth = 1;
                            cnd->branch_rva = b->handler_rva;
                            cnd->cond_addr = b->cond_addr;
                            cnd->jcc_va = jc->addr;
                            cnd->jcc_occurrence = occ;
                            cnd->jcc_force_to = other;
                            cnd->jcc_set_bits = setb;
                            cnd->jcc_clear_bits = clrb;
                            kj++;
                            made = 1;
                            made_round[bi] = 1;
                        }
                    }
                }
            }
        }
        }
        (void)made_round;
    }
    out->jcc_forks = kj;
    if (getenv("VMC_DEBUG"))
        printf("[vmc] D=jcc-flip %d\n", kj);


    /* fork priority: jcc flips (kind 3) and inventory byte flips (kind 2)
       first - they carry branch metadata for the P2.5 structural merge;
       the watchpoint/symbolic coverage forks follow within the budget */
    int cand_order[VMC_MAX_CAND];
    {
        int co = 0;
        for (int ci = 0; ci < cl.n; ci++)
            if (cl.cands[ci].kind == 3) cand_order[co++] = ci;
        for (int ci = 0; ci < cl.n; ci++)
            if (cl.cands[ci].kind == 2) cand_order[co++] = ci;
        for (int ci = 0; ci < cl.n; ci++)
            if (cl.cands[ci].kind == 1) cand_order[co++] = ci;
        for (int ci = 0; ci < cl.n; ci++)
            if (cl.cands[ci].kind == 0) cand_order[co++] = ci;
        Cand *tmp = (Cand *)malloc(sizeof(Cand) * (size_t)(co ? co : 1));
        if (tmp) {
            for (int ci = 0; ci < co; ci++) tmp[ci] = cl.cands[cand_order[ci]];
            for (int ci = 0; ci < co; ci++) cl.cands[ci] = tmp[ci];
            free(tmp);
        }
        cl.n = co;
    }

    for (int ci = 0; ci < cl.n && forks < max_forks; ci++) {
        if (time_s > 0 && (int)(time(NULL) - t0) > time_s) break;
        Cand *c = &cl.cands[ci];
        int want_taken = c->taken ? 0 : 1;




        /* kind 2 (inventory) candidates patch a byte write and measure the
           resulting coverage afterwards; kind 1 candidates duplicate-check
           against the native branch coverage */
        if (c->kind == 1 && cov_has_branch(&cov, c->insn_addr, want_taken))
            continue;
        if (c->kind == 0 && !input_va)
            continue;   /* symbolic fork needs a seeded input region */
        if ((c->kind == 1 || c->kind == 2) &&
            !c->wp_addr)
            continue;
        if (c->kind == 3 && !c->jcc_va)
            continue;

        struct Task tk;
        memset(&tk, 0, sizeof(tk));
        tk.cand_kind = c->kind;
        tk.cand_branch_rva = c->branch_rva;
        tk.cand_cond_addr = c->cond_addr ? c->cond_addr : c->wp_addr;
        tk.cand_occurrence = c->wp_occurrence;
        tk.cand_invert_to = c->wp_invert_to;
        if (c->kind == 3) {
            tk.flip.addr = c->jcc_va;
            tk.flip.occurrence = c->jcc_occurrence;
            tk.flip.force_to = c->jcc_force_to;
            tk.flip.set_bits = c->jcc_set_bits;
            tk.flip.clear_bits = c->jcc_clear_bits;
        }
        if (have_input) {
            memcpy(tk.input, input_orig, (size_t)input_len);
            tk.input_len = (int)input_len;
        }
        tk.depth = c->depth + 1;
        if (tk.depth > max_depth) continue;

        if (c->kind == 0) {
#ifdef HAVE_Z3

            if (!vmsx_z3_active()) continue;
            Z3_solver s = Z3_mk_solver(zctx);
            Z3_solver_inc_ref(zctx, s);
            int nc = c->cond_n;
            int dir_idx = 0;
            for (int i = 0; i < nc; i++) {
                Z3_ast a = (Z3_ast)c->cond_ast[i];
                if (!a) continue;
                Z3_ast cons;
                if (i == nc - 1) {
                    cons = Z3_mk_not(zctx, a);
                } else {






                    cons = a;
                }
                Z3_solver_assert(zctx, s, cons);
                dir_idx++;
            }
            z3_queries++;
            Z3_lbool r = Z3_solver_check(zctx, s);
            if (r == Z3_L_TRUE) {
                z3_sat++;
                Z3_model mdl = Z3_solver_get_model(zctx, s);
                Z3_model_inc_ref(zctx, mdl);
                if (mdl) {
                    unsigned nconsts = Z3_model_get_num_consts(zctx, mdl);
                    for (unsigned k = 0; k < nconsts; k++) {
                        Z3_func_decl fd = Z3_model_get_const_decl(zctx, mdl, k);
                        Z3_symbol sn = Z3_get_decl_name(zctx, fd);
                        const char *nm = Z3_get_symbol_string(zctx, sn);
                        int idx = -1;
                        if (sscanf(nm, "in_%d", &idx) == 1 &&
                            idx >= 0 && idx < (int)input_len) {
                            Z3_ast val = Z3_model_get_const_interp(zctx, mdl, fd);
                            if (val) {
                                unsigned int v8 = 0;
                                if (Z3_get_numeral_uint(zctx, val, &v8))
                                    tk.input[idx] = (BYTE)v8;
                            }
                        }
                    }
                }
                Z3_model_dec_ref(zctx, mdl);
            } else {
                z3_unsat++;
                Z3_solver_dec_ref(zctx, s);
                continue;
            }
            Z3_solver_dec_ref(zctx, s);
#else
            continue;
#endif
        } else {

            tk.watch.addr = c->wp_addr;
            tk.watch.occurrence = c->wp_occurrence;
            tk.watch.invert_to = c->wp_invert_to;
            tk.watch.count_all = (c->kind == 2);
            if (c->kind != 3 && !tk.watch.addr) continue;
        }

        if (task_n < 256) {
            tasks[task_n++] = tk;
        }
    }


    int executed = 0;
    static ForkRun executed_frs[64];
    int executed_frs_n = 0;
    for (int ti = 0; ti < task_n && executed < max_forks; ti++) {
        if (time_s > 0 && (int)(time(NULL) - t0) > time_s) break;
        struct Task *tk = &tasks[ti];
        ForkRun fr;
        if (!fr_start(pe_path, lin, entry_addr,
                      tk->input_len ? tk->input : NULL, input_va,
                      tk->input_len, &tk->watch, insn_budget,
                      &tk->flip, &fr))
            continue;
        forks++;
        executed++;


        for (DWORD64 s = 0; s < fr.rec->insn_count; s++)
            if (fr.rec->insns[s].addr >= vm_lo && fr.rec->insns[s].addr < vm_hi)
                cov_add_addr(&cov, fr.rec->insns[s].addr);
        for (DWORD64 i = 0; i < fr.rec->ctrl_count; i++) {
            VmTrCtrl *c = &fr.rec->ctrl[i];
            if (c->kind == VMTR_CTRL_JMP_IND && c->has_next)
                cov_add_handler(&cov, c->next_addr);
            if (c->kind == VMTR_CTRL_JCC && c->has_next &&
                c->addr >= vm_lo && c->addr < vm_hi) {
                VdecInsn di;
                memset(&di, 0, sizeof(di));
                if (c->seq < fr.rec->insn_count &&
                    vdec_decode_ex(fr.rec->insns[c->seq].bytes,
                                   fr.rec->insns[c->seq].len, &di, 0)) {
                    DWORD64 fall = c->addr + (DWORD64)di.len;
                    cov_add_branch(&cov, c->addr, c->next_addr != fall);
                }
            }
        }
        /* keep every fork trace for the caller (semantics/CFG merge), not
           just the last one */
        if (out->fork_traces < 32) {
            char pbuf[MAX_PATH];
            snprintf(pbuf, sizeof(pbuf), "%s", VMC_FORK_TRACE_PATH);
            char *dot = strrchr(pbuf, '.');
            char fp[MAX_PATH];
            if (dot && dot > pbuf) {
                *dot = 0;
                snprintf(fp, sizeof(fp), "%s_%02d.bin", pbuf,
                         out->fork_traces);
            } else {
                snprintf(fp, sizeof(fp), "%s_%02d", pbuf, out->fork_traces);
            }
            if (vmtr_save(fr.rec, fp)) {
                snprintf(out->fork_trace_paths[out->fork_traces],
                         sizeof(out->fork_trace_paths[0]), "%s", fp);
                if (tk->cand_kind == 2 || tk->cand_kind == 3) {
                    /* metadata for the P2.5 fork merge: which branch this
                       fork flipped and how (byte slot / machine jcc) */
                    int fi = out->fork_traces;   /* forks_info idx == trace idx */
                    out->forks_info[fi].branch_rva = tk->cand_branch_rva;
                    out->forks_info[fi].cond_addr = tk->cand_cond_addr;
                    out->forks_info[fi].wp_occurrence = tk->cand_occurrence;
                    out->forks_info[fi].wp_invert_to = tk->cand_invert_to;
                    out->forks_info[fi].flip_mode = (tk->cand_kind == 3);
                    out->forks_info[fi].flip_jcc_va = tk->flip.addr;
                    out->forks_info[fi].flip_force_to = tk->flip.force_to;
                    out->forks_info_n = fi + 1;
                }
                out->fork_traces++;
            }
        }
        vmtr_save(fr.rec, VMC_FORK_TRACE_PATH);
        if (executed_frs_n < 64) executed_frs[executed_frs_n++] = fr;
        fr_end(&fr);
    }

#ifdef HAVE_Z3
    Z3_del_context(zctx);
#endif

    out->forks = forks;
    out->z3_queries = z3_queries;
    out->z3_sat = z3_sat;
    out->z3_unsat = z3_unsat;
    out->blocks_concolic = (DWORD64)cov.addrs_n;
    out->handler_ids_concolic = (DWORD64)cov.handlers_n;
    out->new_blocks = (int)(out->blocks_concolic - out->blocks_linear);
    out->new_handler_ids = (int)(out->handler_ids_concolic -
                                 out->handler_ids_linear);
    if (kc && !executed)
        snprintf(out->reason, sizeof(out->reason),
                 "%d inventory candidates, 0 forks executed (budget/time)", kc);
    else if (executed) {
        int patched = 0, budgeted = 0, jflips = 0;
        for (int i = 0; i < executed_frs_n; i++) {
            if (executed_frs[i].watch_hits > 0) patched++;
            if (executed_frs[i].budget_hit) budgeted++;
            if (executed_frs[i].watch_hits > 0 &&
                !executed_frs[i].flip_issued)
                jflips++;
        }
        snprintf(out->reason, sizeof(out->reason),
                 "forks: %d executed (%d byte flips + %d jcc flips from %d "
                 "inventory candidates; %d hit the insn budget)",
                 executed, patched - jflips, jflips, kc + kj, budgeted);
    }
    (void)task_n;
    if (getenv("VMC_DEBUG"))
        printf("[vmc-info] traces=%d info_n=%d\n",
               out->fork_traces, out->forks_info_n);
    return 1;
#else
    snprintf(out->error, sizeof(out->error),
             "concolic layer requires libunicorn");
    return 0;
#endif
}

int vmc_write_json(const VmConcolicResult *c, const char *path)
{
    FILE *f = fopen(path, "w");
    if (!f) return 0;
    fprintf(f, "{\n");
    fprintf(f, "  \"input_region\": {\"va\": \"0x%llX\", \"len\": %llu},\n",
            (unsigned long long)c->input_va,
            (unsigned long long)c->input_len);
    fprintf(f, "  \"forks\": %d,\n", c->forks);
    fprintf(f, "  \"z3_queries\": %d,\n", c->z3_queries);
    fprintf(f, "  \"z3_sat\": %d,\n", c->z3_sat);
    fprintf(f, "  \"z3_unsat\": %d,\n", c->z3_unsat);
    fprintf(f, "  \"branch_forks\": %d,\n", c->branch_forks);
    fprintf(f, "  \"jcc_forks\": %d,\n", c->jcc_forks);
    fprintf(f, "  \"fork_traces\": %d,\n", c->fork_traces);
    if (c->reason[0]) {
        fprintf(f, "  \"reason\": \"");
        vj_escape(f, c->reason);
        fprintf(f, "\",\n");
    } else {
        fprintf(f, "  \"reason\": null,\n");
    }
    fprintf(f, "  \"blocks_linear\": %llu,\n",
            (unsigned long long)c->blocks_linear);
    fprintf(f, "  \"blocks_concolic\": %llu,\n",
            (unsigned long long)c->blocks_concolic);
    fprintf(f, "  \"new_blocks\": %d,\n", c->new_blocks);
    fprintf(f, "  \"handler_ids_linear\": %llu,\n",
            (unsigned long long)c->handler_ids_linear);
    fprintf(f, "  \"handler_ids_concolic\": %llu,\n",
            (unsigned long long)c->handler_ids_concolic);
    fprintf(f, "  \"new_handler_ids\": %d,\n", c->new_handler_ids);
    if (c->error[0]) {
        fprintf(f, "  \"error\": \"");
        vj_escape(f, c->error);
        fprintf(f, "\"\n");
    } else {
        fprintf(f, "  \"error\": null\n");
    }
    fprintf(f, "}\n");
    fclose(f);
    return 1;
}
