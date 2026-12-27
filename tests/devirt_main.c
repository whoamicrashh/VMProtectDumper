













#include "vm_devirt.h"
#include "vm_synth.h"
#include <sys/stat.h>
#include <time.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#ifdef _WIN32
#include <direct.h>
#define mkdir(p, m) _mkdir(p)
#endif

#ifndef DEVIRT_LINKED
char g_output_dir[MAX_PATH] = "/tmp/devirt";
int   g_no_smt = 0;
WORD g_machine = 0x8664;
DWORD64 g_image_base = 0;
DWORD g_size_of_image = 0;
volatile LONG g_import_count = 0;
int g_iat_slot_count = 0;
int g_resolved_iat_count = 0;
long g_smt_resolved = -1, g_smt_unresolved = 0, g_smt_already_real = 0,
     g_smt_collatz = 0, g_smt_bombs = 0;
unsigned long long g_smt_instr = 0;

ImportEntry g_imports[MAX_IMPORTS];
IATSlotEntry g_iat_slots[MAX_IAT_SLOTS];

const char *get_basename(const char *p)
{
    const char *a = strrchr(p, '/');
    const char *b = strrchr(p, '\\');
    const char *r = a > b ? a : b;
    return r ? r + 1 : p;
}

int rewrite_resolved_imports_report(void) { return 0; }

#ifndef _WIN32
DWORD GetFileAttributesA(LPCSTR p)
{
    FILE *f = fopen(p, "rb");
    if (!f) return INVALID_FILE_ATTRIBUTES;
    fclose(f);
    return FILE_ATTRIBUTE_NORMAL;
}
#endif
#endif /* DEVIRT_LINKED: when linked into VMProtectDumper.exe the host
          objects (VMProtectDumper.c / iat_rebuild.c / monitor.c) already
          define these globals and helpers exactly once */

static void mkdir_one(const char *path)
{
#ifdef _WIN32
    _mkdir(path);
#else
    mkdir(path, 0755);
#endif
}

/* close + compile + run + step-compare one finished validation batch */
static void vmcov_close_batch(const char *bsrc, const char *bexp,
                              const char *bval, const char *out_dir,
                              int batch, const int *batch_eidx,
                              int batch_cnt, VmEntryResult *entry_rs,
                              VmCoverageSummary *covs)
{
    FILE *vf = fopen(bval, "w");
    if (vf) {
        const char *base = strrchr(bsrc, '/');
        fprintf(vf, "#include <stdio.h>\n#include <stdlib.h>\n");
        fprintf(vf, "#define VM_VALIDATE\n");
        fprintf(vf, "#include \"%s\"\n", base ? base + 1 : bsrc);
        fprintf(vf, "int main(void) {\n");
        for (int b = 0; b < batch_cnt && b < 64; b++) {
            int et = batch_eidx[b];
            fprintf(vf, "    printf(\"ENTRY %%d\\n\", %d);\n", et);
            for (int sg = 0; sg < entry_rs[et].segments; sg++)
                fprintf(vf, "    u64 r%d_%d = devirt_e%d_%d(); "
                        "(void)r%d_%d;\n", et, sg, et, sg, et, sg);
        }
        fprintf(vf, "    printf(\"FINAL 0 CALLS 0\\n\");\n");
        fprintf(vf, "    return 0;\n}\n");
        fclose(vf);
    }
    char bbin[MAX_PATH], blog[MAX_PATH], bgcc[MAX_PATH];
    snprintf(bbin, sizeof(bbin), "%s/vm_entries_batch_%03d_bin", out_dir,
             batch);
    snprintf(blog, sizeof(blog), "%s/vm_entries_batch_%03d_run.log", out_dir,
             batch);
    snprintf(bgcc, sizeof(bgcc), "%s/vm_entries_batch_%03d_gcc.log", out_dir,
             batch);
    char cmd[768];
    snprintf(cmd, sizeof(cmd),
             "gcc -O0 -fwrapv -w -o \"%s\" \"%s\" 2> \"%s\"", bbin, bval,
             bgcc);
    int comp = (vf && system(cmd) == 0);
    if (comp) {
        snprintf(cmd, sizeof(cmd), "\"%s\" > \"%s\" 2>&1", bbin, blog);
        (void)system(cmd);
        /* section-aware step compare: expected vs run log */
        FILE *ef = fopen(bexp, "r");
        FILE *lf = fopen(blog, "r");
        for (int b = 0; b < batch_cnt && b < 64; b++) {
            int et = batch_eidx[b];
            entry_rs[et].states_compared = 0;
            entry_rs[et].mismatches = 0;
        }
        if (ef && lf) {
            char line[512];
            int cur_sec = -2;
            int sec_of_line[65536];
            static char nm_buf[65536][32];
            static unsigned long long v_buf[65536];
            int n_exp = 0;
            while (fgets(line, sizeof(line), ef) && n_exp < 65536) {
                int ei;
                if (sscanf(line, "ENTRY %d", &ei) == 1) {
                    cur_sec = ei;
                    continue;
                }
                char nm[32];
                unsigned long long v;
                if (sscanf(line, "%31[^=]=%llu", nm, &v) == 2) {
                    snprintf(nm_buf[n_exp], 32, "%s", nm);
                    v_buf[n_exp] = v;
                    sec_of_line[n_exp] = cur_sec;
                    n_exp++;
                }
            }
            int i_exp = 0, g_sec = -2;
            while (fgets(line, sizeof(line), lf)) {
                int gi;
                if (sscanf(line, "ENTRY %d", &gi) == 1) {
                    g_sec = gi;
                    continue;
                }
                char nm[32];
                unsigned long long v;
                if (sscanf(line, "%31[^=]=%llu", nm, &v) != 2 ||
                    strncmp(nm, "ret", 3) == 0 ||
                    strcmp(nm, "FINAL") == 0)
                    continue;
                int sec, bad;
                if (i_exp < n_exp) {
                    sec = sec_of_line[i_exp];
                    bad = (sec != g_sec) || strcmp(nm_buf[i_exp], nm) ||
                          v_buf[i_exp] != v;
                } else {
                    sec = g_sec;
                    bad = 1;
                }
                if (sec >= 0 && sec < 1024) {
                    if (bad) entry_rs[sec].mismatches++;
                    else entry_rs[sec].states_compared++;
                }
                if (bad) covs->mismatches++;
                else covs->states_compared++;
                if (i_exp < n_exp) i_exp++;
            }
            while (i_exp < n_exp) {
                int sec = sec_of_line[i_exp];
                if (sec >= 0 && sec < 1024)
                    entry_rs[sec].mismatches++;
                covs->mismatches++;
                i_exp++;
            }
        }
        if (ef) fclose(ef);
        if (lf) fclose(lf);
    }
    for (int b = 0; b < batch_cnt && b < 64; b++) {
        int et = batch_eidx[b];
        if (!comp) {
            snprintf(entry_rs[et].error, sizeof(entry_rs[et].error),
                     "batch compile failed");
            continue;
        }
        entry_rs[et].validated =
            (entry_rs[et].mismatches == 0 && entry_rs[et].states_compared > 0);
        if (entry_rs[et].validated) covs->validated++;
    }
    printf("[*] batch %d: %d entries%s\n", batch, batch_cnt,
           comp ? " validated" : " (compile failed)");
    fflush(stdout);
}

static void mkdirs(const char *path)
{
    char tmp[MAX_PATH];
    snprintf(tmp, sizeof(tmp), "%s", path);
    size_t n = strlen(tmp);
    while (n > 1 && (tmp[n - 1] == '/' || tmp[n - 1] == '\\')) tmp[--n] = 0;
    for (size_t i = 1; i < n; i++) {
        if (tmp[i] == '/' || tmp[i] == '\\') {
            char c = tmp[i];
            tmp[i] = 0;
            mkdir_one(tmp);
            tmp[i] = c;
        }
    }
    mkdir_one(tmp);
    char sub[MAX_PATH];
#ifdef _WIN32
    snprintf(sub, sizeof(sub), "%s\\out", tmp);
#else
    snprintf(sub, sizeof(sub), "%s/out", tmp);
#endif
    mkdir_one(sub);
}

static void wj(int ok, const char *path)
{
    if (ok) printf("[*] %s\n", path);
    else printf("[-] write failed: %s\n", path);
}

int devirt_cli_main(int argc, char **argv)
{
    const char *pe = NULL;
    const char *outdir = NULL;
    int synth = 0;
    int trace_save = 0;
    const char *trace_load = NULL;
    int max_steps = 300000;
    const char *live_dump = NULL;
    const char *live_sidecar = NULL;
    const char *live_stack = NULL;
    DWORD64 live_stack_base = 0;
    int have_live_entry = 0;
    DWORD64 live_entry_rva = 0;
    int timeout_s = 600;
    DWORD64 rec_insns = 4000000, rec_writes = 4000000, rec_ctrl = 1000000;
    char live_args[128] = "";
    DWORD64 live_flags = 0;
    int branch_inventory_only = 0;
    int pseudo_degraded = 0;
    int concolic_forks = 32, concolic_depth = 4, concolic_time_s = 60;
    DWORD64 concolic_budget = 400000;
    int vm_entries_on = 1;          /* P2.6: .text VM-entry coverage */
    int vm_entries_max = 4096;      /* max unique entries to emulate */
    int vm_entries_steps = 200000;  /* per-entry insn budget */
    int vm_entries_batch = 48;     /* entries per validation batch */

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--synthetic")) synth = 1;
        else if (!strncmp(argv[i], "--out=", 6)) outdir = argv[i] + 6;
        else if (!strcmp(argv[i], "--save-trace")) trace_save = 1;
        else if (!strncmp(argv[i], "--trace=", 8)) trace_load = argv[i] + 8;
        else if (!strncmp(argv[i], "--max-steps=", 12))
            max_steps = atoi(argv[i] + 12);
        else if (!strcmp(argv[i], "--branch-inventory")) branch_inventory_only = 1;
        else if (!strcmp(argv[i], "--pseudo-degraded")) pseudo_degraded = 1;
        else if (!strncmp(argv[i], "--vm-entries=", 13))
            vm_entries_on = atoi(argv[i] + 13);
        else if (!strncmp(argv[i], "--vm-entries-max=", 17))
            vm_entries_max = atoi(argv[i] + 17);
        else if (!strncmp(argv[i], "--vm-entries-steps=", 19))
            vm_entries_steps = atoi(argv[i] + 19);
        else if (!strncmp(argv[i], "--vm-entries-batch=", 19))
            vm_entries_batch = atoi(argv[i] + 19);
        else if (!strncmp(argv[i], "--concolic-forks=", 17))
            concolic_forks = atoi(argv[i] + 17);
        else if (!strncmp(argv[i], "--concolic-depth=", 17))
            concolic_depth = atoi(argv[i] + 17);
        else if (!strncmp(argv[i], "--concolic-timeout=", 19))
            concolic_time_s = atoi(argv[i] + 19);
        else if (!strncmp(argv[i], "--concolic-budget=", 18))
            concolic_budget = strtoull(argv[i] + 18, NULL, 0);
        else if (!strncmp(argv[i], "--live-dump=", 12)) live_dump = argv[i] + 12;
        else if (!strncmp(argv[i], "--sidecar=", 10)) live_sidecar = argv[i] + 10;
        else if (!strncmp(argv[i], "--live-stack=", 13)) live_stack = argv[i] + 13;
        else if (!strncmp(argv[i], "--live-stack-base=", 18))
            live_stack_base = strtoull(argv[i] + 18, NULL, 0);
        else if (!strncmp(argv[i], "--live-entry=", 13)) {
            live_entry_rva = strtoull(argv[i] + 13, NULL, 0);
            have_live_entry = 1;
        }
        else if (!strncmp(argv[i], "--timeout=", 10)) timeout_s = atoi(argv[i] + 10);
        else if (!strncmp(argv[i], "--rec-insns=", 12)) rec_insns = strtoull(argv[i]+12, NULL, 0);
        else if (!strncmp(argv[i], "--rec-writes=", 13)) rec_writes = strtoull(argv[i]+13, NULL, 0);
        else if (!strncmp(argv[i], "--rec-ctrl=", 11)) rec_ctrl = strtoull(argv[i]+11, NULL, 0);
        else if (!strncmp(argv[i], "--live-args=", 12))
            strncpy(live_args, argv[i] + 12, sizeof(live_args) - 1);
        else if (!strncmp(argv[i], "--live-flags=", 13))
            live_flags = strtoull(argv[i] + 13, NULL, 0);
        else if (argv[i][0] == '-') {   }
        else pe = argv[i];
    }
    if (!pe && synth) {
        static char sp[MAX_PATH];
#ifdef _WIN32
        snprintf(sp, sizeof(sp), "vm_synth_target.exe");
#else
        snprintf(sp, sizeof(sp), "/tmp/vm_synth_target.exe");
#endif
        static const BYTE in[16] = {
            0x5A, 0x37, 0x11, 0x29, 0x63, 0x2F, 0x07, 0x4D,
            0x91, 0x16, 0x72, 0x38, 0xE4, 0x0B, 0x55, 0x2A,
        };
        if (!vs_build_target(sp, in)) {
            printf("[-] synthetic target build failed\n");
            return 2;
        }
        pe = sp;
        printf("[*] built synthetic VM target: %s\n", pe);
    }
    if (!pe) {
        printf("usage: devirt <target.exe> [--synthetic] [--out=DIR] "
               "[--save-trace] [--trace=FILE]\n"
               "  [--branch-inventory] [--pseudo-degraded]\n"
               "  [--live-dump=SNAP --sidecar=JSON --live-entry=RVA]\n"
               "  [--live-args=rcx,rdx,r8,r9 --live-flags=EF]");
        return 2;
    }
    if (!outdir) {
        static char def[MAX_PATH];
#ifdef _WIN32
        snprintf(def, sizeof(def), "devirt_%s", get_basename(pe));
#else
        snprintf(def, sizeof(def), "/tmp/devirt_%s", get_basename(pe));
#endif
        outdir = def;
    }
    mkdirs(outdir);
#ifdef _WIN32
    remove("vmc_last_fork_trace.bin");
#else
    remove("/tmp/vmc_last_fork_trace.bin");
#endif

    char out_dir[MAX_PATH];
#ifdef _WIN32
    snprintf(out_dir, sizeof(out_dir), "%s\\out", outdir);
#else
    snprintf(out_dir, sizeof(out_dir), "%s/out", outdir);
#endif
    printf("[*] target: %s\n", pe);
    printf("[*] out dir: %s\n", out_dir);

    VmpEmulator *e = vmp_emu_create(pe, (DWORD64)max_steps);
    if (!e) {
        printf("[-] %s\n", vmp_emu_error(NULL));
        return 1;
    }

    VmRecorder *rec = NULL;
    VmRecorder *rec_loaded = NULL;
    if (trace_load) {
        rec = vmtr_load(trace_load);
        if (!rec) {
            printf("[-] cannot load trace %s\n", trace_load);
            vmp_emu_destroy(e);
            return 1;
        }
        printf("[*] loaded trace: %llu insns, %llu writes, %llu ctrl\n",
               (unsigned long long)rec->insn_count,
               (unsigned long long)rec->write_count,
               (unsigned long long)rec->ctrl_count);
    } else {
        rec = vmtr_attach(e, rec_insns, rec_writes, rec_ctrl);
        if (!rec) {
            printf("[-] recorder attach failed\n");
            vmp_emu_destroy(e);
            return 1;
        }
        if (live_dump) {
            strncpy(rec->live_dump_path, live_dump, MAX_PATH - 1);
            if (live_sidecar)
                strncpy(rec->live_sidecar_path, live_sidecar, MAX_PATH - 1);
        }
        const char *reason = NULL;
        DWORD64 used_stack_base = 0;
        const char *used_stack_path = NULL;
        if (!live_dump) {
            reason = vmp_emu_run(e, e->img.image_base + e->img.entry_rva, timeout_s);
            vmtr_note_run(rec, e->img.image_base + e->img.entry_rva,
                           0, NULL, 0, 0, NULL, NULL, 0, max_steps);
        } else {
            VmpSidecar live_sc;
            memset(&live_sc, 0, sizeof(live_sc));
            if (!vmp_snapshot_load(e, live_dump,
                                   live_sidecar ? live_sidecar : NULL, &live_sc)) {
                printf("[-] live snapshot load failed: %s\n", vmp_emu_error(e));
                return 1;
            }
            int continue_at_ctx = 0;
            DWORD64 entry_rva;
            if (have_live_entry) {
                entry_rva = live_entry_rva;
            } else if (live_sc.have_regs) {
                DWORD64 rip = live_sc.regs[16];
                if (rip >= e->img.image_base &&
                    rip < e->img.image_base + e->img.size_of_image) {
                    entry_rva = rip - e->img.image_base;
                    continue_at_ctx = 1;
                } else {
                    entry_rva = e->img.entry_rva;
                }
            } else {
                entry_rva = e->img.entry_rva;
            }
            if (live_sc.stack_size > 0 && live_sc.tag[0]) {
                char auto_stack[MAX_PATH];
                const char *slash = strrchr(live_dump, '\\');
                const char *fwd = strrchr(live_dump, '/');
                const char *dir_end = (slash > fwd) ? slash : fwd;
                int dir_len = dir_end ? (int)(dir_end - live_dump + 1) : 0;
                snprintf(auto_stack, sizeof(auto_stack), "%.*sstack_%s.bin",
                         dir_len, live_dump, live_sc.tag);
                FILE *sf = fopen(auto_stack, "rb");
                if (sf) {
                    fclose(sf);
                    printf("[*] live stack dump %s\n", auto_stack);
                    vmp_snapshot_stack_load(e, auto_stack, live_sc.stack_limit);
                    used_stack_path = auto_stack;
                    used_stack_base = live_sc.stack_limit;
                }
            }
            if (live_stack) {
                vmp_snapshot_stack_load(e, live_stack,
                                        live_stack_base ? live_stack_base
                                                        : live_sc.stack_limit);
                used_stack_path = live_stack;
                used_stack_base = live_stack_base ? live_stack_base
                                                  : live_sc.stack_limit;
            }
            if (continue_at_ctx) {
                vmp_emu_set_regs(e, live_sc.regs);
                reason = vmp_emu_run_ctx(e, e->img.image_base + entry_rva, timeout_s);
                vmtr_note_run(rec, e->img.image_base + entry_rva,
                               0, NULL, 0, 1, live_sc.regs,
                               used_stack_path, used_stack_base, max_steps);
            } else if (live_args[0]) {
                DWORD64 a[4] = {e->img.image_base, 1, 0, 0};
                char tmp[sizeof(live_args)];
                strcpy(tmp, live_args);
                char *tok = strtok(tmp, ",");
                for (int k = 0; k < 4 && tok; k++) {
                    a[k] = strtoull(tok, NULL, 0);
                    tok = strtok(NULL, ",");
                }
                reason = vmp_emu_run_args(e, e->img.image_base + entry_rva,
                                          timeout_s, a[0], a[1], a[2], a[3],
                                          live_flags);
                vmtr_note_run(rec, e->img.image_base + entry_rva,
                               1, a, live_flags, 0, NULL,
                               used_stack_path, used_stack_base, max_steps);
            } else {
                reason = vmp_emu_run(e, e->img.image_base + entry_rva, timeout_s);
                vmtr_note_run(rec, e->img.image_base + entry_rva,
                               0, NULL, 0, 0, NULL,
                               used_stack_path, used_stack_base, max_steps);
            }
            printf("[*] LIVE: emulated from RVA 0x%llX (%s)\n",
                   (unsigned long long)entry_rva,
                   continue_at_ctx ? "captured context" : "entry point, decrypted image");
        }
        printf("[*] emulation stopped: %s\n", reason);
        printf("[*] insns=%llu exceptions=%llu api=%d\n",
               (unsigned long long)e->stats->insns,
               (unsigned long long)e->stats->exceptions,
               e->stats->api_count);
        if (trace_save) {
            char tp[MAX_PATH];
            snprintf(tp, sizeof(tp), "%s/trace.bin", outdir);
            vmtr_save(rec, tp);
            printf("[*] trace saved: %s\n", tp);
        }
    }


    VmModel model;
    char mp[MAX_PATH];
    snprintf(mp, sizeof(mp), "%s/vm_model.json", out_dir);
    printf("\n=== P0: VM model ===\n");
    if (vmm_build(rec, pe, &model)) {
        printf("[+] VIP=%s VSP=%s CTX=%s BASE=%s\n",
               vdec_reg_name(model.vip_reg),
               model.vsp_reg >= 0 ? vdec_reg_name(model.vsp_reg) : "-",
               model.ctx_reg >= 0 ? vdec_reg_name(model.ctx_reg) : "-",
               model.base_reg >= 0 ? vdec_reg_name(model.base_reg) : "-");
        printf("[+] handler table RVA 0x%X, %d entries, %d handlers executed\n",
               model.handler_table_rva, model.handler_table_count,
               model.handler_count);
        printf("[+] dispatches=%d predicted_ok=%d rate=%.4f\n",
               model.dispatch_count, model.predicted_ok, model.prediction_rate);
    } else {
        printf("[-] no VM model: %s\n", model.reason);
    }
    wj(vmm_write_json(&model, mp), mp);


    /* these are huge (VmSemanticsSet ~3MB, VmRecompile ~1.2MB): keep them
       off the stack — devirt_cli_main runs once and exits */
    static VmHandlerStats hst;
    memset(&hst, 0, sizeof(hst));
    printf("\n=== P0: trace-based handler semantics ===\n");
    if (vmh_extract(rec, &model, &hst)) {
        printf("[+] %llu handler instances, %d unique handlers\n",
               (unsigned long long)hst.count, hst.agg_count);
        char hp[MAX_PATH];
        snprintf(hp, sizeof(hp), "%s/handler_executions.json", out_dir);
        wj(vmh_write_json(rec, &model, &hst, hp), hp);
    } else {
        printf("[-] no handler instances extracted\n");
        char hp[MAX_PATH];
        snprintf(hp, sizeof(hp), "%s/handler_executions.json", out_dir);
        VmHandlerStats empty;
        memset(&empty, 0, sizeof(empty));
        wj(vmh_write_json(rec, &model, &empty, hp), hp);
    }


    /* P1.5-pre: branch inventory. For every multi-successor handler, prove
       which observable input (vstack byte / eflags) steers the successor and
       record the (value -> successor) map. Without it, stack-carried (poly)
       VMs cannot fork at all — there is no selector table to invert. */
    static VmBranchInventory brinv;
    memset(&brinv, 0, sizeof(brinv));
    printf("\n=== P1.5-pre: branch inventory ===\n");
    if (model.found && hst.count) {
        vmb_scan(rec, &model, &hst, &brinv);
        printf("[%c] %d multi-successor handlers, %d proven conditions "
               "over %d handlers / %llu instances\n",
               brinv.proven_branches ? '+' : '-',
               brinv.multi_successor_handlers, brinv.proven_branches,
               brinv.total_handlers, (unsigned long long)brinv.total_instances);
        char bp[MAX_PATH];
        snprintf(bp, sizeof(bp), "%s/branch_inventory.json", out_dir);
        wj(vmb_write_json(&brinv, bp), bp);
    } else {
        printf("[-] skipped (no VM model or no handler instances)\n");
        char bp[MAX_PATH];
        snprintf(bp, sizeof(bp), "%s/branch_inventory.json", out_dir);
        wj(vmb_write_json(&brinv, bp), bp);
    }
    if (branch_inventory_only) {
        printf("\n[*] --branch-inventory: stopping after the inventory\n");
        vmp_emu_destroy(e);
        if (rec && rec != rec_loaded) vmtr_detach(rec);
        if (rec_loaded) vmtr_free(rec_loaded);
        printf("\n[*] stage artifacts in %s\n", out_dir);
        return 0;
    }


    static VmSemanticsSet sem;
    memset(&sem, 0, sizeof(sem));
    printf("\n=== P2: symbolic handler semantics ===\n");
    if (model.found) {
        vms_analyze(rec, pe, &model, &hst, &sem, &brinv);
        printf("[+] %d handlers, %d named patterns, %d agree with trace\n",
               sem.count, sem.matched, sem.agreed_with_trace);
        char sp[MAX_PATH];
        snprintf(sp, sizeof(sp), "%s/handler_semantics.json", out_dir);
        wj(vms_write_json(&sem, sp), sp);
    } else {
        printf("[-] skipped: no VM model\n");
    }


    static VmCfg cfg;
    printf("\n=== P2: handler CFG ===\n");
    if (vmcfg_build(&hst, &model, &sem, &cfg)) {
        printf("[+] %d nodes, %d edges (%d trace, %d concolic)\n",
               cfg.node_count, cfg.edge_count, cfg.trace_edges,
               cfg.concolic_edges);
        char jp[MAX_PATH], dp[MAX_PATH];
        snprintf(jp, sizeof(jp), "%s/handler_cfg.json", out_dir);
        snprintf(dp, sizeof(dp), "%s/handler_cfg.dot", out_dir);
        wj(vmcfg_write(&cfg, jp, dp), jp);
    } else {
        printf("[-] no handler CFG (no executed handler pairs)\n");
        char jp[MAX_PATH], dp[MAX_PATH];
        snprintf(jp, sizeof(jp), "%s/handler_cfg.json", out_dir);
        snprintf(dp, sizeof(dp), "%s/handler_cfg.dot", out_dir);
        VmCfg empty;
        memset(&empty, 0, sizeof(empty));
        wj(vmcfg_write(&empty, jp, dp), jp);
    }


    printf("\n=== P1: trace-based recompilation ===\n");
    static VmRecompile rcx;
    memset(&rcx, 0, sizeof(rcx));
    if (vmr_build(rec, &model, &rcx)) {
        printf("[+] recompiled %llu bytes, %d blocks, %d dispatches eliminated, "
               "%d riprel fixups\n",
               (unsigned long long)rcx.code_size, rcx.block_count,
               rcx.dispatch_eliminated, rcx.riprel_fixups);
        char bp[MAX_PATH], jp[MAX_PATH];
        snprintf(bp, sizeof(bp), "%s/recompiled_trace.bin", out_dir);
        snprintf(jp, sizeof(jp), "%s/recompile_diff.json", out_dir);
        wj(vmr_write_bin(&rcx, bp), bp);
        int pass = vmr_step_diff(rec, &model, &rcx, pe, jp);
        printf("[%c] step-by-step diff: %s\n", pass ? '+' : '-',
               pass ? "identical" : "mismatches");
        printf("[*] %s\n", jp);
        char np[MAX_PATH];
        snprintf(np, sizeof(np), "%s/recompiled_native.json", out_dir);
#ifdef _WIN32
        vmr_native_exec(&rcx, pe, &model, np);
        printf("[-] native mmap execution: not in Windows build "
               "(differential emu diff above is authoritative)\n");
#else
        int ran = vmr_native_exec(&rcx, pe, &model, np);
        printf("[%c] native mmap execution: %s\n", ran ? '+' : '-',
               ran ? "executed and returned" : "failed");
#endif
        wj(1, np);
        vmr_free(&rcx);
    } else {
        printf("[-] recompilation: %s\n", rcx.error);
    }


    printf("\n=== P1.5: concolic/DSE ===\n");
    static VmConcolicResult ccr;
    memset(&ccr, 0, sizeof(ccr));
    DWORD64 input_va = synth ? vs_input_va() : 0;
    if (model.found) {
        if (vmc_run(pe, rec, &model, input_va, 16,
                    concolic_forks, concolic_depth, concolic_budget,
                    concolic_time_s, &brinv, &ccr)) {
            printf("[+] forks=%d (inventory candidates %d, traces %d) "
                   "z3(q=%d sat=%d unsat=%d)\n",
                   ccr.forks, ccr.branch_forks, ccr.fork_traces,
                   ccr.z3_queries, ccr.z3_sat, ccr.z3_unsat);
            if (ccr.reason[0]) printf("[*] %s\n", ccr.reason);
            printf("[%c] coverage: linear %llu -> concolic %llu blocks "
                   "(%+d), handlers %llu -> %llu (%+d)\n",
                   ccr.new_blocks > 0 ? '+' : '-',
                   (unsigned long long)ccr.blocks_linear,
                   (unsigned long long)ccr.blocks_concolic,
                   ccr.new_blocks,
                   (unsigned long long)ccr.handler_ids_linear,
                   (unsigned long long)ccr.handler_ids_concolic,
                   ccr.new_handler_ids);
        } else {
            printf("[-] concolic: %s\n", ccr.error);
        }
    } else {
        printf("[-] skipped: no VM model\n");
    }
    char cp[MAX_PATH];
    snprintf(cp, sizeof(cp), "%s/concolic_coverage.json", out_dir);
    wj(vmc_write_json(&ccr, cp), cp);







    if (model.found) {
        /* merge every fork trace produced by the concolic pass (not only the
           last one) into the handler semantics and the CFG */
        const char *merge_paths[33];
        int merge_n = 0;
        for (int fi = 0; fi < ccr.fork_traces && fi < 32; fi++)
            merge_paths[merge_n++] = ccr.fork_trace_paths[fi];
        if (!merge_n) merge_paths[merge_n++] = VMC_FORK_TRACE_PATH;
        int added_total = 0;
        for (int mi = 0; mi < merge_n; mi++) {
            VmRecorder *fork_tr = vmtr_load(merge_paths[mi]);
            if (!fork_tr) continue;
            VmHandlerStats fst;
            memset(&fst, 0, sizeof(fst));
            if (vmh_extract(fork_tr, &model, &fst)) {
                VmSemanticsSet sem_f;
                if (vms_analyze(fork_tr, pe, &model, &fst, &sem_f, NULL)) {
                    int added = 0;
                    for (int i = 0; i < sem_f.count &&
                                    sem.count < VMS_MAX_HANDLERS; i++) {
                        int known = 0;
                        for (int k = 0; k < sem.count; k++)
                            if (sem.handler_rva[k] ==
                                sem_f.handler_rva[i])
                                { known = 1; break; }
                        if (!known) {
                            sem.sem[sem.count] = sem_f.sem[i];
                            sem.handler_rva[sem.count] =
                                sem_f.handler_rva[i];
                            if (sem_f.sem[i].matched) sem.matched++;
                            sem.count++;
                            added++;
                        }
                    }
                    added_total += added;
                }
                vmcfg_merge_concolic(&cfg, fork_tr);
            }
            vmtr_free(fork_tr);
        }
        if (added_total) {
            printf("[*] concolic merge: +%d handler patterns, "
                   "sem total %d (%d matched)\n",
                   added_total, sem.count, sem.matched);
            char sp2[MAX_PATH];
            snprintf(sp2, sizeof(sp2),
                     "%s/handler_semantics.json", out_dir);
            wj(vms_write_json(&sem, sp2), sp2);
        }
        char jp[MAX_PATH], dp[MAX_PATH];
        snprintf(jp, sizeof(jp), "%s/handler_cfg.json", out_dir);
        snprintf(dp, sizeof(dp), "%s/handler_cfg.dot", out_dir);
        if (cfg.concolic_edges)
            printf("[*] cfg after concolic merge: %d edges "
                   "(%d trace, %d concolic)\n",
                   cfg.edge_count, cfg.trace_edges, cfg.concolic_edges);
        vmcfg_write(&cfg, jp, dp);
    }


    printf("\n=== P2.5: pseudocode recovery ===\n");
    static VmPseudocode pc;
    memset(&pc, 0, sizeof(pc));
    BYTE input_bytes[16] = {0};
    int have_input = 0;
    if (model.found) {
        if (vmp_emu_read_mem(e, input_va, input_bytes, 16))
            have_input = 1;
    }
    if (model.found) {
        int okp;
        if (model.vm_poly) {
            /* stack-carried bytecode: full P2.5 via the VM-stack model;
               the concolic fork traces are merged into the op-chain so
               branches become structural if/else with both sides */
            okp = vmp_run_poly(rec, &model, &hst, &sem, &brinv,
                               ccr.fork_trace_paths,
                               ccr.fork_traces,
                               ccr.fork_traces ? ccr.forks_info : NULL,
                               ccr.forks_info_n,
                               out_dir, pe, &pc);
            if (okp)
                printf("[+] pseudocode (VM-stack model): %s\n", pc.verdict);
            else
                printf("[-] pseudocode (VM-stack model): %s\n",
                       pc.error[0] ? pc.error : "failed");
            printf("[*] branches: %d structural (if/else, both sides; %d "
                   "proven, %d pinned), %d comments; forks %d/%d "
                   "validated\n",
                   pc.branches_structural, pc.conds_proven,
                   pc.conds_pinned, pc.branches_comment,
                   pc.forks_validated, pc.forks_merged);
        } else {
            okp = vmp_run(rec, &model, &sem, &cfg, out_dir, pe,
                          input_va, synth ? vs_output_va() : 0,
                          have_input ? input_bytes : NULL, 16, &pc);
            printf("[%c] pseudocode: %s\n", okp ? '+' : '-',
                   okp ? pc.verdict : (pc.error[0] ? pc.error : "failed"));
        }
        if (pc.generated)
            printf("[*] %s\n", pc.path_source);
        if (!okp && pseudo_degraded) {
            VmPseudocode pd;
            memset(&pd, 0, sizeof(pd));
            if (vmp_run_degraded(rec, &model, &sem, &hst, &brinv, &cfg,
                                 out_dir, pe, &pd)) {
                printf("[+] degraded partial listing: %s "
                       "(%d handlers, %d unknown)\n",
                       pd.path_source, pd.handlers_listed,
                       pd.unknown_handlers);
                pc = pd;
            } else {
                printf("[-] degraded listing: %s\n", pd.error);
            }
        }
    } else {
        vmp_run(rec, &model, NULL, NULL, out_dir, pe, 0, 0, NULL, 0, &pc);
        printf("[-] pseudocode: %s\n", pc.error);
    }
    char pcp[MAX_PATH];
    snprintf(pcp, sizeof(pcp), "%s/pseudocode_validation.json", out_dir);
    wj(vmp_write_json(&pc, pcp), pcp);


    printf("\n=== P3: loop summarization ===\n");
    VmLoopSummary loops[16];
    int nl = vml_scan(rec, NULL, loops, 16);
    for (int i = 0; i < nl; i++) {
        printf("[%c] loop @%llX: %s, %s (iters=%llu, z3=%d)\n",
               loops[i].found ? '+' : '-',
               (unsigned long long)loops[i].loop_head,
               loops[i].op, loops[i].closed_form,
               (unsigned long long)loops[i].iterations,
               loops[i].z3_verified);
    }
    if (!nl) printf("[-] no loop candidates\n");
    char lp[MAX_PATH];
    snprintf(lp, sizeof(lp), "%s/loop_summaries.json", out_dir);
    wj(vml_write_json(loops, nl, lp), lp);


    /* rolling key of the poly dispatcher: per-handler ADD/XOR/ROL transforms
       with Z3-verified closed forms */
    printf("\n=== P3: rolling key extraction ===\n");
    if (model.rolling_count) {
        char rp[MAX_PATH];
        snprintf(rp, sizeof(rp), "%s/rolling_key_outputs.json", out_dir);
        wj(vml_rolling_json(&model, rp), rp);
        printf("[+] %d transforms -> %s\n", model.rolling_count, rp);
    } else {
        char rp[MAX_PATH];
        snprintf(rp, sizeof(rp), "%s/rolling_key_outputs.json", out_dir);
        wj(vml_rolling_json(&model, rp), rp);
        printf("[-] no rolling-key transforms in this trace"
               " (recorded in %s)\n", rp);
    }


    /* P2.6: .text VM-entry coverage. The static decode scan finds every
       call site into the VM buffers; every unique target is emulated from
       the same live snapshot and environment as the linear baseline,
       decoded with the VM-stack model, listed and step-validated. */
    printf("\n=== P2.6: .text VM-entry coverage ===\n");
    if (model.found && model.vm_poly && rec && rec->live_dump_path[0] &&
        vm_entries_on) {
#ifdef _WIN32
        printf("[-] the coverage stage needs the native validation pipeline "
               "(run the Linux build or validate recorded traces there)\n");
#else
        static DWORD64 cov_rvas[1024];
        static int cov_sites[1024];
        int jmp_tails = 0;
        int n_targets = vmcov_scan_text(e, cov_rvas, cov_sites, 1024,
                                        &jmp_tails);
        int total_sites = 0;
        for (int i = 0; i < n_targets; i++) total_sites += cov_sites[i];
        printf("[+] scan: %d call sites -> %d unique VM entries "
               "(+%d jmp tails)\n", total_sites, n_targets, jmp_tails);
        if (!n_targets) {
            printf("[-] no VM entry call sites found in .text\n");
        } else {
        static VmEntryResult entry_rs[1024];
        int entry_n = 0;
        VmCoverageSummary covs;
        memset(&covs, 0, sizeof(covs));
        covs.call_sites = total_sites;
        covs.unique_targets = n_targets;
        covs.jmp_tails = jmp_tails;

        char ent_path[MAX_PATH];
        snprintf(ent_path, sizeof(ent_path),
                 "%s/devirtualized_pseudocode_entries.c", out_dir);
        FILE *esf = fopen(ent_path, "w");
        if (esf) {
            fprintf(esf, "/*\n * devirtualized pseudocode - the remaining\n"
                    " * .text VM entries of the live-captured VMProtect 3.x\n"
                    " * ultra run, recovered with the same VM-stack model\n"
                    " * (each entry = its own function set; pins namespaced\n"
                    " * e<entry>_vmcall_/e<entry>_vm_ld_).\n"
                    " *\n"
                    " * Validated in batches: vm_entries_batch_*.c (compiled,\n"
                    " * executed, every vN assignment compared step-by-step\n"
                    " * with the recorded journal; see vm_entries.json).\n"
                    " */\n\n");
            fprintf(esf, "typedef unsigned char u8;\n");
            fprintf(esf, "typedef unsigned long long u64;\n\n");
            fprintf(esf, "#ifdef VM_VALIDATE\n#include <stdio.h>\n");
            fprintf(esf, "#define VTRACE(n,v) printf(\"%%s=%%llu\\n\", n, "
                    "(unsigned long long)(v))\n");
            fprintf(esf, "#else\n#define VTRACE(n,v) ((void)0)\n#endif\n\n");
            fprintf(esf, "static u64 rol(u64 v, u64 k) { k &= 63; return k ? "
                    "((v << k) | (v >> (64 - k))) : v; }\n\n");
        }

        static DWORD64 seen_sig[1024];
        int seen_n = 0;
        static VmHandlerStats hst_cov;
        if (hst_cov.exec) free(hst_cov.exec);
        memset(&hst_cov, 0, sizeof(hst_cov));

        int batch = 0, batch_cnt = 0;
        int batch_eidx[64];
        char bsrc[MAX_PATH], bexp[MAX_PATH], bval[MAX_PATH];
        FILE *bsf = NULL, *bef = NULL;

        DWORD64 saved_max_steps = e->max_steps;
        int run_max = n_targets < vm_entries_max ? n_targets : vm_entries_max;

        for (int ti = 0; ti < run_max; ti++) {
            if ((ti & 15) == 0 || ti == run_max - 1) {
                printf("[*] entry %d/%d (rva 0x%llX)\n", ti + 1, run_max,
                       (unsigned long long)cov_rvas[ti]);
                fflush(stdout);
            }
            VmEntryResult *er = &entry_rs[entry_n];
            memset(er, 0, sizeof(*er));
            er->entry_rva = cov_rvas[ti];
            er->call_sites = cov_sites[ti];
            entry_n++;
            covs.ran++;

            vmp_snapshot_load(e, rec->live_dump_path,
                              rec->live_sidecar_path[0]
                                  ? rec->live_sidecar_path : NULL, NULL);
            if (rec->run_stack_path[0] && rec->run_stack_limit)
                vmp_snapshot_stack_load(e, rec->run_stack_path,
                                        rec->run_stack_limit);
            vmtr_reset(rec);
            e->max_steps = e->stats->insns + (DWORD64)vm_entries_steps;
            const char *rr = vmp_emu_run(e, e->img.image_base + cov_rvas[ti],
                                        30);

            if (hst_cov.exec) free(hst_cov.exec);
            memset(&hst_cov, 0, sizeof(hst_cov));
            if (!vmh_extract(rec, &model, &hst_cov) || hst_cov.count < 4) {
                snprintf(er->error, sizeof(er->error), "no VM chain (%s)",
                         rr ? rr : "-");
                covs.no_chain++;
                continue;
            }
            er->ran = 1;
            er->instances = hst_cov.count;
            er->handlers = hst_cov.agg_count;
            covs.ran_ok++;

            /* dedup identical chains (many call sites share one function) */
            DWORD64 sig = hst_cov.count * 1000003ULL;
            {
                int tail = hst_cov.count < 8 ? (int)hst_cov.count : 8;
                for (int q = 0; q < tail; q++)
                    sig = sig * 31 + hst_cov.exec[q].handler_rva;
                for (int q = 0; q < tail; q++)
                    sig = sig * 31 +
                          hst_cov.exec[hst_cov.count - 1 - q].handler_rva;
            }
            int reuse = -1;
            for (int q = 0; q < seen_n; q++)
                if (seen_sig[q] == sig) { reuse = q; break; }
            if (reuse >= 0) {
                er->reused = 1;
                covs.reused++;
                continue;
            }
            if (seen_n < 1024) seen_sig[seen_n++] = sig;

            /* the listing text goes to a memory stream so it lands both in
               the combined artifact and the current validation batch */
            char *etext = NULL, *eexp = NULL;
            size_t etext_sz = 0, eexp_sz = 0;
            FILE *ms = open_memstream(&etext, &etext_sz);
            FILE *ms2 = open_memstream(&eexp, &eexp_sz);
            char fn[48];
            snprintf(fn, sizeof(fn), "devirt_e%d", ti);
            int ops = 0, segs_l = 0;
            int listed = (ms && ms2 &&
                          vmsbc_entry_listing(rec, &model, &hst_cov, &sem,
                                              &brinv, pe, ms, ms2, fn, ti,
                                              &ops, &segs_l));
            if (ms) fclose(ms);
            if (ms2) fclose(ms2);
            if (!listed || !etext || !etext_sz) {
                snprintf(er->error, sizeof(er->error), "listing failed");
                free(etext);
                free(eexp);
                covs.ran_fail++;
                continue;
            }
            er->ops = ops;
            er->segments = segs_l;
            er->listed = 1;
            covs.listed++;

            if (!bsf) {
                snprintf(bsrc, sizeof(bsrc),
                         "%s/vm_entries_batch_%03d.c", out_dir, batch);
                snprintf(bexp, sizeof(bexp),
                         "%s/vm_entries_batch_%03d_expected.txt", out_dir,
                         batch);
                snprintf(bval, sizeof(bval),
                         "%s/vm_entries_batch_%03d_main.c", out_dir, batch);
                bsf = fopen(bsrc, "w");
                bef = fopen(bexp, "w");
                if (bsf) {
                    fprintf(bsf, "typedef unsigned char u8;\n");
                    fprintf(bsf, "typedef unsigned long long u64;\n\n");
                    fprintf(bsf, "#ifdef VM_VALIDATE\n#include <stdio.h>\n");
                    fprintf(bsf, "#define VTRACE(n,v) printf(\"%%s=%%llu\\n\", "
                            "n, (unsigned long long)(v))\n");
                    fprintf(bsf, "#else\n#define VTRACE(n,v) ((void)0)\n"
                            "#endif\n\n");
                    fprintf(bsf, "static u64 rol(u64 v, u64 k) { k &= 63; "
                            "return k ? ((v << k) | (v >> (64 - k))) : v; }"
                            "\n\n");
                }
                batch_cnt = 0;
            }
            if (!bsf || !bef) {
                free(etext);
                free(eexp);
                continue;
            }
            fwrite(etext, 1, etext_sz, bsf);
            if (esf) fwrite(etext, 1, etext_sz, esf);
            fprintf(bef, "ENTRY %d\n", ti);
            if (eexp && eexp_sz) fwrite(eexp, 1, eexp_sz, bef);
            free(etext);
            free(eexp);
            if (batch_cnt < 64) batch_eidx[batch_cnt] = ti;
            batch_cnt++;

            if (batch_cnt >= vm_entries_batch) {
                /* ---- validate the finished batch ---- */
                fclose(bsf);
                fclose(bef);
                bsf = NULL;
                bef = NULL;
                vmcov_close_batch(bsrc, bexp, bval, out_dir, batch,
                                  batch_eidx, batch_cnt, entry_rs, &covs);
                batch++;
                batch_cnt = 0;
            }
        }
        e->max_steps = saved_max_steps;
        /* the trailing partial batch validates too */
        if (batch_cnt > 0 && bsf) {
            fclose(bsf);
            fclose(bef);
            vmcov_close_batch(bsrc, bexp, bval, out_dir, batch,
                              batch_eidx, batch_cnt, entry_rs, &covs);
            batch++;
            batch_cnt = 0;
            bsf = NULL;
            bef = NULL;
        }
        if (bsf) fclose(bsf);
        if (bef) fclose(bef);
        if (esf) fclose(esf);

        int cov_ok = 0;
        for (int i = 0; i < entry_n; i++)
            if (entry_rs[i].validated) cov_ok++;
        printf("[+] coverage: %d/%d targets emulated, %d with chains, "
               "%d reused, %d listed, %d validated (0 mismatches), "
               "%llu states compared\n",
               covs.ran, run_max, covs.ran_ok, covs.reused, covs.listed,
               cov_ok, (unsigned long long)covs.states_compared);
        char ejp[MAX_PATH];
        snprintf(ejp, sizeof(ejp), "%s/vm_entries.json", out_dir);
        wj(vmcov_write_json(entry_rs, entry_n, &covs, ejp), ejp);

        pc.entries_generated = covs.listed;
        pc.entries_validated = cov_ok;
        pc.entry_states_compared = covs.states_compared;
        char pcp2[MAX_PATH];
        snprintf(pcp2, sizeof(pcp2), "%s/pseudocode_validation.json",
                 out_dir);
        wj(vmp_write_json(&pc, pcp2), pcp2);
        }
#endif
    } else {
        printf("[-] skipped (needs a live poly VM; --vm-entries=0 to "
               "disable)\n");
    }


    vmp_emu_destroy(e);
    if (rec && rec != rec_loaded) vmtr_detach(rec);
    if (rec_loaded) vmtr_free(rec_loaded);

    printf("\n[*] stage artifacts in %s\n", out_dir);
    return 0;
}

#ifdef DEVIRT_STANDALONE
int main(int argc, char **argv)
{
    return devirt_cli_main(argc, argv);
}
#endif
