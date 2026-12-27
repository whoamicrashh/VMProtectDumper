#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include "shim/windows.h"
#include "../vmpdevirt.h"

char g_output_dir[MAX_PATH] = "/tmp/fuzz_vmp_image";
int   g_no_smt = 0;
WORD g_machine = 0x8664;
DWORD64 g_image_base = 0;
DWORD g_size_of_image = 0;
volatile LONG g_import_count = 0;
int g_iat_slot_count = 0;
int g_resolved_iat_count = 0;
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

static BYTE *g_seed = NULL;
static size_t g_seed_len = 0;
static unsigned long g_rs = 1;

static unsigned long rnd_next(void)
{
    g_rs = g_rs * 1103515245UL + 12345UL;
    return (g_rs >> 16) & 0x7FFF;
}

static int run_case(const char *path)
{
    VmpImage img;
    memset(&img, 0, sizeof(img));
    if (!vmp_image_load(&img, path)) return 0;
    VmpImportSlot slots[64];
    vmp_image_imports(&img, slots, 64);
    DWORD probe_off = 0;
    vmp_image_rva_to_off(&img, (DWORD)(rnd_next() & 0xFFFF), &probe_off);
    for (int i = 0; i < img.sec_count; i++) {
        if (img.secs[i].raw_size && img.secs[i].raw_ptr < img.size) {
            volatile BYTE b = img.data[img.secs[i].raw_ptr];
            (void)b;
        }
    }
    free(img.data);
    return 1;
}

static int write_case(const BYTE *buf, size_t len)
{
    FILE *f = fopen("/tmp/fuzz_vmp_image/case.bin", "wb");
    if (!f) return 0;
    fwrite(buf, 1, len, f);
    fclose(f);
    return 1;
}

int main(int argc, char **argv)
{
    mkdir("/tmp/fuzz_vmp_image", 0755);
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
        g_rs = (unsigned long)time(NULL) ^ 0x9E3779B9UL;
        printf("[*] selfmut fuzzing vmp_image: %ld iters, seed %zu B\n",
               iters, g_seed_len);
        long crashes = 0;
        for (long it = 0; it < iters; it++) {
            size_t len = g_seed_len;
            BYTE buf[1 << 16];
            if (g_seed_len > sizeof(buf)) len = sizeof(buf);
            memcpy(buf, g_seed, len);
            int nmut = 1 + (int)(rnd_next() % 16);
            for (int m = 0; m < nmut; m++) {
                size_t pos = (size_t)(rnd_next() % 0x1000);
                if (pos >= len) pos = len ? len - 1 : 0;
                int kind = (int)(rnd_next() % 4);
                if (kind == 0) buf[pos] ^= (BYTE)(1u << (rnd_next() % 8));
                else if (kind == 1) buf[pos] = (BYTE)(rnd_next() & 0xFF);
                else if (kind == 2) {
                    size_t q = (size_t)(rnd_next() % 0x100);
                    if (q < len) buf[pos] = buf[q];
                } else buf[pos] ^= (BYTE)(rnd_next() & 0xFF);
            }
            if (!write_case(buf, len)) return 2;
            pid_t pid = fork();
            if (pid == 0) {
                run_case("/tmp/fuzz_vmp_image/case.bin");
                _exit(0);
            }
            int st = 0;
            waitpid(pid, &st, 0);
            if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
                crashes++;
                char keep[512];
                snprintf(keep, sizeof(keep),
                         "/tmp/fuzz_vmp_image/crash_%ld.bin", it);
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
        int ok = run_case(argv[i]);
        printf("[case] %s -> %s\n", argv[i], ok ? "parsed" : "rejected");
    }
    return 0;
}
