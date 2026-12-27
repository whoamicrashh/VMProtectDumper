#include "vm_devirt.h"
#include "vm_synth.h"
#include <sys/stat.h>

char g_output_dir[MAX_PATH] = "/tmp/test_vm_full";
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

DWORD GetFileAttributesA(LPCSTR p)
{
    FILE *f = fopen(p, "rb");
    if (!f) return INVALID_FILE_ATTRIBUTES;
    fclose(f);
    return FILE_ATTRIBUTE_NORMAL;
}

static int g_pass = 0, g_fail = 0;

static void check(int ok, const char *what)
{
    if (ok) {
        g_pass++;
        printf("  [PASS] %s\n", what);
    } else {
        g_fail++;
        printf("  [FAIL] %s\n", what);
    }
}

int main(void)
{
    mkdir("/tmp/test_vm_full", 0755);
    static const BYTE in[16] = {
        0x5A, 0x37, 0x11, 0x29, 0x63, 0x2F, 0x07, 0x4D,
        0x91, 0x16, 0x72, 0x38, 0xE4, 0x0B, 0x55, 0x2A,
    };
    const char *sp = "/tmp/vm_synth_full.exe";
    check(vs_build_target(sp, in), "synthetic VM target built");

    VmpEmulator *e = vmp_emu_create(sp, 300000);
    check(e != NULL, "emulator created");
    if (!e) return 1;

    VmRecorder *rec = vmtr_attach(e, 4000000, 4000000, 1000000);
    check(rec != NULL, "recorder attached");
    if (!rec) return 1;

    const char *reason = vmp_emu_run(e, e->img.image_base + e->img.entry_rva, 300);
    printf("  [*] emulation stopped: %s (insns=%llu)\n", reason,
           (unsigned long long)e->stats->insns);
    check(strstr(reason, "FAKE_STUB_RET") != NULL ||
          strstr(reason, "exit@") != NULL,
          "emulation ran to a natural stop");

    static VmModel model;
    check(vmm_build(rec, sp, &model), "P0: VM model built");
    check(model.found && model.prediction_rate > 0.95,
          "P0: dispatch prediction rate > 0.95");

    static VmHandlerStats hst;
    memset(&hst, 0, sizeof(hst));
    check(vmh_extract(rec, &model, &hst), "P0: handler instances extracted");
    check(hst.count >= 100, "P0: handler instance count >= 100");
    check(hst.agg_count >= 8, "P0: unique handlers >= 8");

    static VmSemanticsSet sem;
    memset(&sem, 0, sizeof(sem));
    static VmBranchInventory brinv_t;
    memset(&brinv_t, 0, sizeof(brinv_t));
    check(vms_analyze(rec, sp, &model, &hst, &sem, &brinv_t),
          "P2: semantics analyzed");
    check(sem.count == hst.agg_count, "P2: every handler has a pattern");
    check(sem.matched == sem.count, "P2: all patterns named (no UNKNOWN)");
    check(sem.agreed_with_trace >= sem.count - 2,
          "P2: patterns agree with trace deltas");

    static VmCfg cfg;
    check(vmcfg_build(&hst, &model, &sem, &cfg), "P2: handler CFG built");
    check(cfg.edge_count >= hst.agg_count - 1, "P2: CFG covers the flow");

    static VmRecompile rcx;
    memset(&rcx, 0, sizeof(rcx));
    check(vmr_build(rec, &model, &rcx), "P1: trace recompiled");
    check(rcx.dispatch_eliminated >= 100,
          "P1: dispatches eliminated");
    char jp[MAX_PATH];
    snprintf(jp, sizeof(jp), "%s/out/recompile_diff.json", g_output_dir);
    check(vmr_step_diff(rec, &model, &rcx, sp, jp),
          "P1: step-by-step differential: identical");
    snprintf(jp, sizeof(jp), "%s/out/recompiled_native.json", g_output_dir);
#ifdef __SANITIZE_ADDRESS__
    printf("  [SKIP] P1: recompiled code executes natively (ASan owns the "
           "image-base range; run the unsanitized build for this check)\n");
#else
    check(vmr_native_exec(&rcx, sp, &model, jp),
          "P1: recompiled code executes natively");
#endif
    vmr_free(&rcx);

    static VmConcolicResult ccr;
    memset(&ccr, 0, sizeof(ccr));
    DWORD64 input_va = vs_input_va();
    check(vmc_run(sp, rec, &model, input_va, 16, 32, 4, 400000, 60,
                  &brinv_t, &ccr),
          "P1.5: concolic/DSE fork ran");
    check(ccr.forks >= 1, "P1.5: at least one fork taken");

    VmRecorder *fork_tr = vmtr_load("/tmp/vmc_last_fork_trace.bin");
    if (fork_tr) {
        VmHandlerStats fst;
        memset(&fst, 0, sizeof(fst));
        if (vmh_extract(fork_tr, &model, &fst)) {
            VmSemanticsSet sem_f;
            if (vms_analyze(fork_tr, sp, &model, &fst, &sem_f, NULL)) {
                for (int i = 0; i < sem_f.count &&
                                sem.count < VMS_MAX_HANDLERS; i++) {
                    int known = 0;
                    for (int k = 0; k < sem.count; k++)
                        if (sem.handler_rva[k] == sem_f.handler_rva[i])
                            { known = 1; break; }
                    if (!known) {
                        sem.sem[sem.count] = sem_f.sem[i];
                        sem.handler_rva[sem.count] = sem_f.handler_rva[i];
                        if (sem_f.sem[i].matched) sem.matched++;
                        sem.count++;
                    }
                }
            }
        }
        vmcfg_merge_concolic(&cfg, fork_tr);
        vmtr_free(fork_tr);
    }

    BYTE input_bytes[16] = {0};
    int have_input = vmp_emu_read_mem(e, input_va, input_bytes, 16);
    VmPseudocode pc;
    memset(&pc, 0, sizeof(pc));
    int okp = vmp_run(rec, &model, &sem, &cfg, g_output_dir, sp,
                      input_va, vs_output_va(),
                      have_input ? input_bytes : NULL, 16, &pc);
    check(okp, "P2.5: pseudocode recovered and validated equivalent");
    check(pc.generated && pc.validation_ran && pc.mismatches == 0,
          "P2.5: compiled+ran+step-compared with zero mismatches");
    check(pc.has_loop && pc.has_if_else && pc.has_call,
          "P2.5: structured loop + if/else + call present");

    VmLoopSummary loops[16];
    int nl = vml_scan(rec, NULL, loops, 16);
    check(nl >= 1, "P3: loop candidates scanned");

    vmtr_detach(rec);
    vmp_emu_destroy(e);
    printf("\nTotal: %d PASS, %d FAIL\n", g_pass, g_fail);
    if (g_fail) {
        printf("RESULT FAIL\n");
        return 1;
    }
    printf("RESULT OK\n");
    return 0;
}
