#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include "shim/windows.h"
#include "../vmpd.h"
#include "../smtengine.h"

char g_output_dir[MAX_PATH] = "/tmp/fuzz_smtdecoder";
int   g_no_smt = 0;
WORD g_machine = 0x8664;
DWORD64 g_image_base = 0x140000000ULL;
DWORD g_size_of_image = 0;
volatile LONG g_import_count = 0;
int g_iat_slot_count = 0;
int g_resolved_iat_count = 0;
ImportEntry g_imports[MAX_IMPORTS];
IATSlotEntry g_iat_slots[MAX_IAT_SLOTS];
long g_smt_resolved = -1, g_smt_unresolved = 0, g_smt_already_real = 0,
     g_smt_collatz = 0, g_smt_bombs = 0;
unsigned long long g_smt_instr = 0;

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

static BYTE *g_seed = NULL;
static size_t g_seed_len = 0;
static unsigned long g_rs = 1;

static unsigned long rnd_next(void)
{
    g_rs = g_rs * 1103515245UL + 12345UL;
    return (g_rs >> 16) & 0x7FFF;
}

static int run_case(const BYTE *buf, size_t len)
{
    static tu32 slots[8];
    mkdir(g_output_dir, 0755);
    char path[512];
    snprintf(path, sizeof(path), "%s/case.bin", g_output_dir);
    FILE *f = fopen(path, "wb");
    if (!f) return 0;
    fwrite(buf, 1, len, f);
    fclose(f);

    SmtContext ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.image_base = 0x140000000ULL;
    ctx.image_size = (tu32)len;
    ctx.machine = 0x8664;
    ctx.ep_rva = 0;
    snprintf(ctx.dump_path, sizeof(ctx.dump_path), "%s", path);
    snprintf(ctx.output_dir, sizeof(ctx.output_dir), "%s", g_output_dir);
    strcpy(ctx.target_name, "case.bin");
    slots[0] = (tu32)(len > 0x40 ? 0x30 : 0);
    slots[1] = (tu32)(len > 0x100 ? 0xF0 : 1);
    slots[2] = (tu32)(len > 4 ? 3 : 0);
    ctx.slot_rvas = slots;
    ctx.slot_count = len > 0x100 ? 3 : 1;
    ctx.trace_enabled = 0;
    static SmtSlotFix fixes[64];
    ctx.fixes = fixes;
    ctx.fix_count = 0;
    smt_engine_run(&ctx);
    return 1;
}

int main(int argc, char **argv)
{
    mkdir(g_output_dir, 0755);
    if (argc > 2 && !strcmp(argv[1], "--selfmut")) {
        FILE *sf = fopen(argv[2], "rb");
        if (!sf) {
            printf("[-] cannot open seed %s\n", argv[2]);
            return 2;
        }
        fseek(sf, 0, SEEK_END);
        long sz = ftell(sf);
        fseek(sf, 0, SEEK_SET);
        if (sz < 16 || sz > (1 << 20)) {
            printf("[-] seed size out of range: %ld\n", sz);
            fclose(sf);
            return 2;
        }
        g_seed = (BYTE *)malloc((size_t)sz);
        g_seed_len = fread(g_seed, 1, (size_t)sz, sf);
        fclose(sf);
        long iters = argc > 3 ? atol(argv[3]) : 20000;
        g_rs = (unsigned long)time(NULL) ^ 0x2545F491UL;
        printf("[*] selfmut fuzzing smtdecoder: %ld iters, seed %zu B\n",
               iters, g_seed_len);
        long crashes = 0;
        for (long it = 0; it < iters; it++) {
            size_t len = g_seed_len;
            BYTE buf[1 << 16];
            if (g_seed_len > sizeof(buf)) len = sizeof(buf);
            memcpy(buf, g_seed, len);
            int nmut = 1 + (int)(rnd_next() % 24);
            for (int m = 0; m < nmut; m++) {
                size_t pos = (size_t)(rnd_next() % 0x400);
                if (pos >= len) pos = len ? len - 1 : 0;
                buf[pos] ^= (BYTE)(rnd_next() & 0xFF);
            }
            pid_t pid = fork();
            if (pid == 0) {
                run_case(buf, len);
                _exit(0);
            }
            int st = 0;
            waitpid(pid, &st, 0);
            if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
                crashes++;
                char keep[512];
                snprintf(keep, sizeof(keep),
                         "/tmp/fuzz_smtdecoder/crash_%ld.bin", it);
                FILE *kf = fopen(keep, "wb");
                if (kf) {
                    fwrite(buf, 1, len, kf);
                    fclose(kf);
                }
                printf("[-] crash at iter %ld (case saved: %s)\n", it, keep);
            }
            if ((it & 1023) == 1023)
                printf("[*] iter %ld ok (crashes so far: %ld)\n", it, crashes);
        }
        printf("[+] selfmut done: %ld iters, %ld crashes\n", iters, crashes);
        free(g_seed);
        return crashes ? 1 : 0;
    }
    for (int i = 1; i < argc; i++) {
        FILE *f = fopen(argv[i], "rb");
        if (!f) continue;
        static BYTE buf[1 << 16];
        size_t n = fread(buf, 1, sizeof(buf), f);
        fclose(f);
        run_case(buf, n);
        printf("[case] %s -> run\n", argv[i]);
    }
    return 0;
}
