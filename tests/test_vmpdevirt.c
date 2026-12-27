#include "vmpdevirt.h"
#include "vm_synth.h"
#include <sys/stat.h>
#ifdef VMP_UNICORN
#include <unicorn/unicorn.h>
#include <unicorn/x86.h>
#endif

char g_output_dir[MAX_PATH] = "/tmp/vmp_test";
int   g_no_smt = 0;
WORD g_machine = 0x8664;
DWORD64 g_image_base = 0;
DWORD g_size_of_image = 0;
volatile LONG g_import_count = 0;
int   g_iat_slot_count = 0;
int   g_resolved_iat_count = 0;
long g_smt_resolved = -1;
long g_smt_unresolved = 0;
long g_smt_already_real = 0;
long g_smt_collatz = 0;
long g_smt_bombs = 0;
unsigned long long g_smt_instr = 0;

ImportEntry g_imports[MAX_IMPORTS];
IATSlotEntry g_iat_slots[MAX_IAT_SLOTS];

const char *get_basename(const char *path)
{
    const char *sl = strrchr(path, '/');
    const char *bs = strrchr(path, '\\');
    const char *p = (sl > bs) ? sl : bs;
    return p ? p + 1 : path;
}

int rewrite_resolved_imports_report(void)
{
    return 0;
}

DWORD GetFileAttributesA(LPCSTR path)
{
    FILE *f = fopen(path, "rb");
    if (!f) return INVALID_FILE_ATTRIBUTES;
    fclose(f);
    return FILE_ATTRIBUTE_NORMAL;
}

#define T_IMAGE_BASE   0x140000000ULL
#define T_SIZE_IMAGE   0x4670000
#define T_TEXT_RVA     0x1000
#define T_RDATA_RVA    0x2000
#define T_IAT_RVA      0x1b92000
#define T_Y_RVA        0x1b93000
#define T_Y_RAW_OFF    0xF000
#define T_Y_RAW_SIZE   0x2ADAA00
#define T_HT_RVA       0x466d000
#define T_Y_VSIZE      0x2ADD000
#define T_NJ_RVA       0x46000
#define T_NJ_VSIZE     0x1B4C000

static const char *g_dirs[] = {"/tmp/vmp_test", "/tmp/vmp_test/out"};

static char g_exe[MAX_PATH];
static char g_dump[MAX_PATH];
static char g_sidecar[MAX_PATH];

static void build_pe(void)
{
    static const BYTE input[16] = {
        0x5A, 0x37, 0x11, 0x29, 0x63, 0x2F, 0x07, 0x4D,
        0x91, 0x16, 0x72, 0x38, 0xE4, 0x0B, 0x55, 0x2A,
    };
    if (!vs_build_target(g_exe, input)) exit(2);
}

static int g_pass = 0;
static int g_fail = 0;

static void check(const char *name, int ok, const char *why)
{
    printf("  [%s] %s%s%s\n", ok ? "PASS" : "FAIL", name,
           ok ? "" : ": ", ok ? "" : (why ? why : ""));
    if (ok) g_pass++;
    else g_fail++;
}

static void wr64(BYTE *p, unsigned long long v)
{
    for (int i = 0; i < 8; i++) p[i] = (BYTE)((v >> (8 * i)) & 0xFF);
}

static void wr32(BYTE *p, DWORD v)
{
    for (int i = 0; i < 4; i++) p[i] = (BYTE)((v >> (8 * i)) & 0xFF);
}

static void wr16(BYTE *p, WORD v)
{
    p[0] = (BYTE)(v & 0xFF);
    p[1] = (BYTE)((v >> 8) & 0xFF);
}

static void build_headers(BYTE *img)
{
    memcpy(img, "MZ", 2);
    wr32(img + 0x3C, 0x80);
    memcpy(img + 0x80, "PE\0\0", 4);
    wr16(img + 0x84, 0x8664);
    wr16(img + 0x86, 2);
    wr32(img + 0x88, 0);
    wr32(img + 0x8C, 0);
    wr32(img + 0x90, 0);
    wr16(img + 0x94, 0xF0);
    wr16(img + 0x96, 0x22);
    wr16(img + 0x98, 0x20B);
    wr32(img + 0xA8, 0x1000);
    wr64(img + 0xB0, T_IMAGE_BASE);
    wr32(img + 0xC8, T_SIZE_IMAGE);
    wr32(img + 0xCC, 0x400);
    wr32(img + 0xD8, 0x38);
    BYTE *st = img + 0x188;
    memcpy(st, ".text", 6);
    wr32(st + 8, 0x1000);
    wr32(st + 12, T_TEXT_RVA);
    wr32(st + 16, 0x200);
    wr32(st + 20, 0x400);
    wr32(st + 36, 0x60000020);
    memcpy(st + 40, ".#Y@", 5);
    wr32(st + 48, T_Y_VSIZE);
    wr32(st + 52, T_Y_RVA);
    wr32(st + 56, 0x100);
    wr32(st + 60, 0x600);
    wr32(st + 76, 0x60000020);
}

static void build_text(BYTE *text)
{
    text[0] = 0xB8;
    wr32(text + 1, 42);
    text[5] = 0xC3;
}

static void build_snapshot(void)
{
    BYTE *img = (BYTE *)calloc(1, T_SIZE_IMAGE);
    if (!img) { printf("[-] out of memory\n"); exit(2); }

    build_headers(img);
    build_text(img + T_TEXT_RVA);

    for (int i = 0; i < 5; i++)
        wr64(img + T_IAT_RVA + i * 0x10, 0x7ff000000000ULL + (unsigned long long)i * 0x10);

    for (int i = 0; i < 0x1000; i++)
        img[T_HT_RVA + i] = (BYTE)(0x80 + (i % 0x7F));

    DWORD stub_rva = T_Y_RVA + 0x1000;
    img[stub_rva] = 0xE9;
    DWORD rel = T_TEXT_RVA - (stub_rva + 5);
    wr32(img + stub_rva + 1, rel);

    FILE *f = fopen(g_dump, "wb");
    if (!f) { printf("[-] cannot create %s\n", g_dump); exit(2); }
    fwrite(img, 1, T_SIZE_IMAGE, f);
    fclose(f);

    VmpSidecarModule mods[2];
    memset(mods, 0, sizeof(mods));
    mods[0].base = T_IMAGE_BASE;
    mods[0].size = T_SIZE_IMAGE;
    strcpy(mods[0].path, "C:\\test\\target.exe");
    mods[1].base = 0x7ff000000000ULL;
    mods[1].size = 0x1f0000;
    strcpy(mods[1].path, "C:\\Windows\\system32\\kernel32.dll");
    DWORD64 live_regs[17];
    for (int i = 0; i < 17; i++) live_regs[i] = 0;
    live_regs[4] = 0xC0FFEE;
    live_regs[7] = VMP_FAKE_STACK - 0x800;
    live_regs[16] = T_IMAGE_BASE + T_Y_RVA + 0x1000;
    vmp_live_sidecar_write(g_sidecar, "t2_text", 4242, T_IMAGE_BASE, T_SIZE_IMAGE,
                           mods, 2, img + T_IAT_RVA, 0x58,
                           img + T_HT_RVA, 0x1000,
                           VMP_FAKE_STACK, VMP_FAKE_STACK - 0x10000, 0x10000,
                           live_regs);
    free(img);
}

static void t1(void)
{
    VmpEmulator *e = vmp_emu_create(g_exe, 10);
    if (!e) { check("T1 PE mapper", 0, vmp_emu_error(NULL)); return; }
    BYTE mz[2] = {0};
    vmp_emu_read_mem(e, T_IMAGE_BASE, mz, 2);
    int ok = mz[0] == 'M' && mz[1] == 'Z' && e->img.size_of_image == T_SIZE_IMAGE;
    check("T1 PE mapper: MZ at ImageBase, SizeOfImage=0x4670000", ok,
          mz[0] == 'M' ? "size mismatch" : "MZ missing");
    vmp_emu_destroy(e);
}

static void t2(void)
{
    VmpEmulator *e = vmp_emu_create(g_exe, 10);
    if (!e) { check("T2 IAT fill", 0, vmp_emu_error(NULL)); return; }
    int ok = 1;
    for (int i = 0; i < 5; i++) {
        unsigned long long v = 0;
        vmp_emu_read_mem(e, T_IMAGE_BASE + T_IAT_RVA + (unsigned long long)i * 0x10, &v, 8);
        int in_misc = v >= 0x51000000ULL && v < 0x52000000ULL;
        int in_scratch = v >= 0x52000000ULL && v < 0x53000000ULL;
        int in_k32 = v >= VMP_FAKE_K32_BASE && v < VMP_FAKE_K32_BASE + 0x40000ULL;
        int in_nt = v >= VMP_FAKE_NTDLL_BASE && v < VMP_FAKE_NTDLL_BASE + 0x40000ULL;
        if (!(in_misc || in_scratch || in_k32 || in_nt)) ok = 0;
    }
    check("T2 IAT: 5 slots filled with dispatch stubs", ok, "slot out of fake range");
    vmp_emu_destroy(e);
}

static void t3(void)
{
    VmpEmulator *e = vmp_emu_create(g_exe, 10);
    if (!e) { check("T3 anti-anti-debug", 0, vmp_emu_error(NULL)); return; }
    BYTE bd = 1;
    DWORD ngf = 1;
    unsigned long long gs = 0;
    vmp_emu_read_mem(e, VMP_FAKE_PEB + 0x2, &bd, 1);
    vmp_emu_read_mem(e, VMP_FAKE_PEB + 0xBC, &ngf, 4);
    vmp_emu_gs_base(e, &gs);
    int ok = bd == 0 && ngf == 0 && gs == VMP_FAKE_TEB;
    check("T3 anti-anti-debug: PEB clean, GS to TEB", ok, "flags not clean");
    vmp_emu_destroy(e);
}

static void t4(void)
{
#ifdef VMP_UNICORN
    uc_engine *uc = NULL;
    if (uc_open(UC_ARCH_X86, UC_MODE_64, &uc) != UC_ERR_OK) {
        check("T4 unicorn semantics", 0, "uc_open failed");
        return;
    }
    uc_mem_map(uc, 0x1000, 0x1000, UC_PROT_ALL);
    BYTE code[] = { 0x48, 0x31, 0xC0, 0xB8, 0x2A, 0x00, 0x00, 0x00, 0x90 };
    uc_mem_write(uc, 0x1000, code, sizeof(code));
    uc_err err = uc_emu_start(uc, 0x1000, 0x1000 + sizeof(code), 0, 0);
    unsigned long long rax = 0;
    uc_reg_read(uc, UC_X86_REG_RAX, &rax);
    uc_close(uc);
    check("T4 unicorn: mov eax,42 executes correctly", err == UC_ERR_OK && rax == 42,
          "semantics broken");
#else
    check("T4 unicorn: mov eax,42 executes correctly", 0, "libunicorn missing");
#endif
}

static void t5t6(void)
{
    VmpImage img;
    if (!vmp_image_load(&img, g_exe)) {
        check("T5 VMP section detect", 0, "cannot load PE");
        check("T6 handler table", 0, "cannot load PE");
        return;
    }
    VmpAnalysis an;
    vmp_analyze(&img, &an);
    int ok5 = an.vmp_sec_count == 1 && strcmp(an.vmp_secs[0].name, ".#Y@") == 0 &&
              an.vmp_secs[0].entropy > 7.0;
    check("T5 analyzer: .#Y@ detected by entropy", ok5, "section not detected");

    VmpHandlerTable *t = &an.table;
    int ok6 = t->found && t->total_dwords == 640 && t->nonzero == 607 &&
              t->unique == 451 && t->in_nj == 377;
    char why[128];
    snprintf(why, sizeof(why), "got %d/%d/%d/%d", t->total_dwords, t->nonzero,
             t->unique, t->in_nj);
    check("T6 handler table: 607/640 entries, 451 unique, 377 into .n!J", ok6, why);
    vmp_image_free(&img);
}

static void t7(void)
{
    VmpEmulator *e = vmp_emu_create(g_exe, 400000);
    if (!e) { check("T7 offline emulation", 0, vmp_emu_error(NULL)); return; }
    const char *reason = vmp_emu_run(e, T_IMAGE_BASE + T_TEXT_RVA, 60);
    char why[96];
    snprintf(why, sizeof(why), "insns=%llu reason=%s",
             (unsigned long long)e->stats->insns, reason);
    check("T7 emulation: over 100k instructions from EP offline",
          e->stats->insns > 100000, why);
    vmp_emu_destroy(e);
}

static void t8(void)
{
    VmpDevirtOptions opt;
    memset(&opt, 0, sizeof(opt));
    strncpy(opt.pe_path, g_exe, MAX_PATH - 1);
    strncpy(opt.out_dir, g_dirs[1], MAX_PATH - 1);
    opt.max_steps = 400000;
    opt.timeout_s = 60;
    opt.run_lift = 1;
    opt.run_smt = 0;
    if (vmpdevirt_run(&opt) != 0) {
        check("T8 lifter", 0, "pipeline failed");
        return;
    }

    char report[MAX_PATH], summary[MAX_PATH], trace_txt[MAX_PATH];
    snprintf(report, sizeof(report), "%s/report.json", g_dirs[1]);
    snprintf(summary, sizeof(summary), "%s/lift_summary.json", g_dirs[1]);
    snprintf(trace_txt, sizeof(trace_txt), "%s/devirtualized_trace.txt", g_dirs[1]);

    VjNode *rep = vj_parse_file(report);
    if (!rep) { check("T8 lifter", 0, "report.json unreadable"); return; }
    VjNode *insns = vj_get(rep, "last_insns");
    int report_ok = insns && vj_len(insns) == 2048;
    vj_free(rep);

    VjNode *sum = vj_parse_file(summary);
    int lift_ok = 0;
    if (sum) {
        VjNode *cats = vj_get(sum, "categories");
        VjNode *dt = vj_get(cats, "data-transfer");
        VjNode *cf = vj_get(cats, "control-flow");
        VjNode *ar = vj_get(cats, "arith");
        VjNode *total = vj_get(sum, "total_trace");
        lift_ok = dt && cf && ar && vj_num(dt) > 0 && vj_num(cf) > 0 &&
                  vj_num(ar) > 0 && vj_num(total) == 2048;
        vj_free(sum);
    }

    FILE *tf = fopen(trace_txt, "r");
    int trace_lines = 0;
    if (tf) {
        char ln[256];
        while (fgets(ln, sizeof(ln), tf)) trace_lines++;
        fclose(tf);
    }

    check("T8 lifter: trace parsed, classified, artifacts written",
          report_ok && lift_ok && trace_lines > 100,
          report_ok ? "lift artifacts incomplete" : "report trace incomplete");
}

static void t9(void)
{
    VmpEmulator *e = vmp_emu_create(g_exe, 10);
    if (!e) { check("T9 live snapshot load", 0, vmp_emu_error(NULL)); return; }
    VmpSidecar sc9;
    memset(&sc9, 0, sizeof(sc9));
    if (!vmp_snapshot_load(e, g_dump, g_sidecar, &sc9)) {
        check("T9 live snapshot load", 0, "snapshot load failed");
        vmp_emu_destroy(e);
        return;
    }
    unsigned long long iat = 0;
    vmp_emu_read_mem(e, T_IMAGE_BASE + T_IAT_RVA, &iat, 8);
    BYTE tbl[0x1000];
    vmp_emu_read_mem(e, T_IMAGE_BASE + T_HT_RVA, tbl, sizeof(tbl));
    int nz = 0;
    for (int i = 0; i < 0x1000; i++)
        if (tbl[i]) nz++;

    if (sc9.have_regs)
        vmp_emu_set_regs(e, sc9.regs);
    DWORD64 back[17] = {0};
    vmp_emu_regs(e, back);
    int regs_ok = sc9.have_regs && back[4] == 0xC0FFEE &&
                  back[16] == T_IMAGE_BASE + T_Y_RVA + 0x1000;

    int ok = iat == 0x7ff000000000ULL && e->live_iat_size == 0x58 && nz > 512 && regs_ok;
    char why[128];
    snprintf(why, sizeof(why), "iat=0x%llX live_iat=%u nz=%d regs=%d",
             iat, e->live_iat_size, nz, regs_ok);
    check("T9 LIVE: snapshot loads, IAT not overwritten, handler table alive", ok, why);
    vmp_emu_destroy(e);
}

static void t10(void)
{
    VmpEmulator *e = vmp_emu_create(g_exe, 200000);
    if (!e) { check("T10 live emulation", 0, vmp_emu_error(NULL)); return; }
    if (!vmp_snapshot_load(e, g_dump, NULL, NULL)) {
        check("T10 live emulation", 0, "snapshot load failed");
        vmp_emu_destroy(e);
        return;
    }
    DWORD64 stub_va = T_IMAGE_BASE + T_Y_RVA + 0x1000;
    const char *reason = vmp_emu_run(e, stub_va, 60);
    DWORD64 oce_rva = e->orig_code_entry - T_IMAGE_BASE;
    int ok = e->stats->insns >= 1 && reason && reason[0] &&
             e->orig_code_entry_valid && oce_rva == T_TEXT_RVA;
    char why[128];
    snprintf(why, sizeof(why), "insns=%llu reason=%s oce=0x%llX",
             (unsigned long long)e->stats->insns, reason ? reason : "none",
             (unsigned long long)oce_rva);
    check("T10 LIVE: emulation from decrypted state starts, original code reached",
          ok, why);
    vmp_emu_destroy(e);
}

static void t11(void)
{
    int tags_ok = vmp_live_tag_count() == 4 &&
                  strcmp(vmp_live_tag(0), "t0_suspended") == 0 &&
                  strcmp(vmp_live_tag(1), "t1_warm") == 0 &&
                  strcmp(vmp_live_tag(2), "t2_text") == 0 &&
                  strcmp(vmp_live_tag(3), "t3_final") == 0;

    VmpSidecar sc;
    int load_ok = vmp_sidecar_load(&sc, g_sidecar);
    int fields_ok = load_ok && strcmp(sc.tag, "t2_text") == 0 && sc.pid == 4242 &&
                    sc.image_base == T_IMAGE_BASE && sc.image_size == T_SIZE_IMAGE &&
                    sc.module_count == 2 && sc.modules[1].base == 0x7ff000000000ULL &&
                    sc.iat_len == 0x58 && sc.ht_len == 0x1000 &&
                    sc.stack_base == VMP_FAKE_STACK && sc.stack_size == 0x10000 &&
                    sc.have_regs && sc.regs[4] == 0xC0FFEE &&
                    sc.regs[7] == VMP_FAKE_STACK - 0x800 &&
                    sc.regs[16] == T_IMAGE_BASE + T_Y_RVA + 0x1000;

    int cap_rc = vmp_live_capture(g_exe, "/tmp/vmp_test/live_out", 100, 100, 100, 50, 0);
    int cap_declined = cap_rc != VMP_LIVE_OK;

    check("T11 LIVE component: 4 native snapshots, sidecar format, no PowerShell",
          tags_ok && fields_ok && cap_declined,
          tags_ok ? "sidecar roundtrip failed" : "tags wrong");
}

int main(void)
{
    for (size_t i = 0; i < sizeof(g_dirs) / sizeof(g_dirs[0]); i++)
        mkdir(g_dirs[i], 0755);

    snprintf(g_exe, sizeof(g_exe), "%s/synthetic_target.exe", g_dirs[0]);
    snprintf(g_dump, sizeof(g_dump), "%s/dump_t2_text.bin", g_dirs[0]);
    snprintf(g_sidecar, sizeof(g_sidecar), "%s/dump_t2_text.sidecar.json", g_dirs[0]);

    printf("[*] building synthetic target: %s\n", g_exe);
    build_pe();
    build_snapshot();
    printf("[*] target ready\n\n");

    t1();
    t2();
    t3();
    t4();
    t5t6();
    t7();
    t8();
    t9();
    t10();
    t11();

    printf("\nTotal: %d PASS, %d FAIL\n", g_pass, g_fail);
    printf("%s\n", g_fail ? "RESULT FAIL" : "RESULT OK");
    return g_fail ? 1 : 0;
}
