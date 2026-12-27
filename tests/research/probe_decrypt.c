#include "vmpdevirt.h"
#include <sys/stat.h>
#include <stdio.h>

char g_output_dir[MAX_PATH] = "/tmp/probe_run";
int   g_no_smt = 0;
WORD g_machine = 0x8664;
DWORD64 g_image_base = 0;
DWORD g_size_of_image = 0;
volatile LONG g_import_count = 0;
int g_iat_slot_count = 0;
int g_resolved_iat_count = 0;
long g_smt_resolved = -1, g_smt_unresolved = 0, g_smt_already_real = 0, g_smt_collatz = 0, g_smt_bombs = 0;
unsigned long long g_smt_instr = 0;
ImportEntry g_imports[MAX_IMPORTS];
IATSlotEntry g_iat_slots[MAX_IAT_SLOTS];
const char *get_basename(const char *p)
{
    const char *a = strrchr(p, '/'), *b = strrchr(p, '\\');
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

int main(int argc, char **argv)
{
    VmpEmulator *e = vmp_emu_create(argv[1], 300000);
    if (!e) { printf("[-] %s\n", vmp_emu_error(NULL)); return 1; }
    e->stats->insns = 0;
    const char *reason = vmp_emu_run(e, e->img.image_base + e->img.entry_rva, 300);
    printf("[*] stopped: %s insns=%llu\n", reason,
           (unsigned long long)e->stats->insns);

    DWORD soi = e->img.size_of_image;
    BYTE *mem = (BYTE *)malloc(soi);
    if (!vmp_emu_read_mem(e, e->img.image_base, mem, soi)) {
        printf("[-] read back failed\n");
        return 1;
    }

    const char *names[5] = {".text", ".n!J", ".~u>", ".#Y@", NULL};
    for (int k = 0; names[k]; k++) {
        for (int i = 0; i < e->img.sec_count; i++) {
            VmpSection *s = &e->img.secs[i];
            if (strcmp(s->name, names[k]) != 0) continue;
            DWORD len = s->vsize;
            if (len > 0x100000) len = 0x100000;
            int nz = 0;
            for (DWORD j = 0; j < len; j++)
                if (mem[s->rva + j]) nz++;
            printf("[*] section %s in-emulator nonzero bytes: 0x%X of 0x%X (first 0x100000)\n",
                   s->name, nz, len);
            if (nz) {
                printf("    first nonzero region:\n");
                for (DWORD j = 0; j < len && nz > 0; j++) {
                    if (!mem[s->rva + j]) continue;
                    printf("    rva 0x%X:", s->rva + j);
                    for (int q = 0; q < 32; q++)
                        printf(" %02X", mem[s->rva + j + q]);
                    printf("\n");
                    nz = 0;
                }
            }
        }
    }
    free(mem);
    vmp_emu_destroy(e);
    return 0;
}
