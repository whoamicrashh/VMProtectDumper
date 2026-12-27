#include "vmpdevirt.h"
#include <sys/stat.h>
#include <stdio.h>

char g_output_dir[MAX_PATH] = "/tmp/probe_run";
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
int rewrite_resolved_imports_report(void) { return 0; }
DWORD GetFileAttributesA(LPCSTR path)
{
    FILE *f = fopen(path, "rb");
    if (!f) return INVALID_FILE_ATTRIBUTES;
    fclose(f);
    return FILE_ATTRIBUTE_NORMAL;
}

static void wr64(BYTE *p, unsigned long long v)
{
    for (int i = 0; i < 8; i++) p[i] = (BYTE)((v >> (8 * i)) & 0xFF);
}

int main(int argc, char **argv)
{
    mkdir("/tmp/probe_run", 0755);

    VmpImage img;
    if (!vmp_image_load(&img, argv[1])) {
        printf("[-] load failed\n");
        return 1;
    }
    printf("[*] machine=0x%04X base=0x%llX size_of_image=0x%X ep_rva=0x%X secs=%d\n",
           img.machine, (unsigned long long)img.image_base, img.size_of_image,
           img.entry_rva, img.sec_count);
    printf("[*] dd: import rva=0x%X size=0x%X | iat rva=0x%X size=0x%X | tls rva=0x%X size=0x%X\n",
           img.dd_import_rva, img.dd_import_size, img.dd_iat_rva, img.dd_iat_size,
           img.dd_tls_rva, img.dd_tls_size);
    for (int i = 0; i < img.sec_count; i++) {
        VmpSection *s = &img.secs[i];
        char e[32] = "-";
        if (s->raw_size >= 0x1000 && (size_t)s->raw_ptr + s->raw_size <= img.size) {
            DWORD n = s->raw_size > 0x100000 ? 0x100000 : s->raw_size;
            snprintf(e, sizeof(e), "%.4f", vmp_entropy(img.data + s->raw_ptr, n));
        }
        printf("    %-10s rva=0x%-9X vs=0x%-9X raw=0x%-9X ptr=0x%-9X ch=0x%08X ent=%s\n",
               s->name, s->rva, s->vsize, s->raw_size, s->raw_ptr,
               s->characteristics, e);
    }

    VmpAnalysis an;
    vmp_analyze(&img, &an);
    printf("[*] vmp sections=%d\n", an.vmp_sec_count);
    if (an.table.found)
        printf("[*] table: rva=0x%X dwords=%d nz=%d uniq=%d in_buf=%d low=%d in_table_sec=%d buf=%s\n",
               an.table.rva, an.table.total_dwords, an.table.nonzero, an.table.unique,
               an.table.in_nj, an.table.low_text, an.table.in_y, an.table.buffer_sec);

    VmpImportSlot slots[VMP_MAX_IMPORTS];
    int nimp = vmp_image_imports(&img, slots, VMP_MAX_IMPORTS);
    printf("[*] imports on disk: %d\n", nimp);
    for (int i = 0; i < nimp && i < 8; i++)
        printf("    slot rva=0x%X %s!%s\n", slots[i].slot_rva, slots[i].dll, slots[i].func);

    if (argc > 2 && strcmp(argv[2], "emu") == 0) {
        unsigned long long steps = argc > 3 ? strtoull(argv[3], NULL, 0) : 300000;
        VmpEmulator *e = vmp_emu_create(argv[1], steps);
        if (!e) { printf("[-] emu: %s\n", vmp_emu_error(NULL)); return 1; }

        printf("[*] TLS callbacks:\n");
        VmpTlsCb tls[16];
        int tn = vmp_emu_run_tls(e, tls, 16);
        for (int i = 0; i < tn; i++)
            printf("    rva=0x%llX %s%s\n", (unsigned long long)tls[i].rva,
                   tls[i].ok ? "ok" : "failed", tls[i].ok ? "" : tls[i].err);

        e->stats->insns = 0;
        const char *reason = vmp_emu_run(e, img.image_base + img.entry_rva, 600);
        printf("[*] stopped: %s\n", reason);
        printf("[*] insns=%llu exceptions=%llu api=%d trace=%d\n",
               (unsigned long long)e->stats->insns,
               (unsigned long long)e->stats->exceptions,
               e->stats->api_count, e->stats->trace_count);

        DWORD64 regs[17];
        if (vmp_emu_regs(e, regs)) {
            printf("[*] regs:");
            for (int i = 0; i < 17; i++) printf(" %s=0x%llX", vmp_emu_reg_name(i), regs[i]);
            printf("\n");
        }
        printf("[*] last 12 trace insns:\n");
        VmpStats *st = e->stats;
        int total = st->trace_count < VMP_TRACE_CAP ? st->trace_count : VMP_TRACE_CAP;
        for (int k = total < 12 ? total : 12; k >= 1; k--) {
            VmpTraceInsn *t = &st->trace[(st->trace_pos - k + VMP_TRACE_CAP) % VMP_TRACE_CAP];
            printf("    0x%llX:", (unsigned long long)t->addr);
            for (int b = 0; b < t->len; b++) printf(" %02X", t->bytes[b]);
            printf("\n");
        }
        vmp_emu_destroy(e);
    }
    (void)wr64;
    return 0;
}
