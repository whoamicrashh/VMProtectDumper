#include "vmpdevirt.h"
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
    g_vmp_env_read_log = 1;
    e->stats->insns = 0;
    const char *reason = vmp_emu_run(e, e->img.image_base + e->img.entry_rva, 300);
    printf("[*] stopped: %s insns=%llu\n", reason,
           (unsigned long long)e->stats->insns);
    vmp_emu_env_reads_dump();
    vmp_emu_destroy(e);
    return 0;
}
