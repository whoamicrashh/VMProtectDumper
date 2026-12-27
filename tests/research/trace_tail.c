#include "vm_devirt.h"
#include <capstone/capstone.h>
#include <stdlib.h>

int rewrite_resolved_imports_report(void) { return 0; }

DWORD GetFileAttributesA(LPCSTR p)
{
    FILE *f = fopen(p, "rb");
    if (!f) return INVALID_FILE_ATTRIBUTES;
    fclose(f);
    return FILE_ATTRIBUTE_NORMAL;
}

char g_output_dir[MAX_PATH] = "/tmp/trace_tail";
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

int main(int argc, char **argv)
{
    if (argc < 2) {
        printf("usage: %s trace.bin [N] [around_rva]\n", argv[0]);
        return 2;
    }
    int n = argc > 2 ? atoi(argv[2]) : 40;
    VmRecorder *r = vmtr_load(argv[1]);
    if (!r) {
        printf("[-] load failed\n");
        return 1;
    }
    printf("[*] insns=%llu writes=%llu ctrl=%llu\n",
           (unsigned long long)r->insn_count,
           (unsigned long long)r->write_count,
           (unsigned long long)r->ctrl_count);
    DWORD64 base = 0x140000000;
    csh cs;
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &cs) != CS_ERR_OK) {
        printf("[-] capstone open failed\n");
        return 1;
    }
    cs_option(cs, CS_OPT_DETAIL, CS_OPT_OFF);
    DWORD64 from = r->insn_count > (DWORD64)n ? r->insn_count - n : 0;
    printf("--- last %llu insns ---\n", (unsigned long long)(r->insn_count - from));
    for (DWORD64 i = from; i < r->insn_count; i++) {
        VmTrInsn *t = &r->insns[i];
        cs_insn *ins;
        size_t cnt = 0;
        char text[128];
        cnt = cs_disasm(cs, t->bytes, t->len, t->addr, 1, &ins);
        if (cnt)
            snprintf(text, sizeof(text), "%s %s", ins->mnemonic, ins->op_str);
        else
            snprintf(text, sizeof(text), "(bad) %02X %02X %02X",
                     t->bytes[0], t->bytes[1], t->bytes[2]);
        printf("%8llu  %016llX  %-44s %s\n", (unsigned long long)i,
               (unsigned long long)t->addr, text, "");
        if (cnt) cs_free(ins, cnt);
    }
    printf("--- last ctrl records ---\n");
    DWORD64 cfrom = r->ctrl_count > 12 ? r->ctrl_count - 12 : 0;
    static const char *kn[] = {"?", "JCC", "JMP", "CALL", "RET",
                              "JMP_IND", "CALL_IND", "OTHER_IND"};
    for (DWORD64 i = cfrom; i < r->ctrl_count; i++) {
        VmTrCtrl *c = &r->ctrl[i];
        printf("%8llu  seq=%llu %s @%llX -> %s%llX\n",
               (unsigned long long)i, (unsigned long long)c->seq,
               kn[c->kind < 8 ? c->kind : 0],
               (unsigned long long)c->addr,
               c->has_next ? "" : "?",
               (unsigned long long)c->next_addr);
        if (c->kind >= VMTR_CTRL_JMP_IND) {
            for (int g = 0; g < 16; g++)
                printf("      %s=%llX%s", vdec_reg_name(g),
                       (unsigned long long)c->regs[g],
                       (g % 4 == 3) ? "\n" : "");
        }
    }
    printf("--- last writes ---\n");
    DWORD64 wfrom = r->write_count > 20 ? r->write_count - 20 : 0;
    for (DWORD64 i = wfrom; i < r->write_count; i++) {
        VmTrWrite *w = &r->writes[i];
        printf("%8llu  seq=%-8llu %llX size=%u val=%llX%s\n",
               (unsigned long long)i, (unsigned long long)w->seq,
               (unsigned long long)w->addr, w->size,
               (unsigned long long)w->value,
               w->partial ? " (partial)" : "");
    }
    printf("--- rva hint: 0x426D3CA ---\n");
    for (DWORD64 i = 0; i < r->insn_count; i++) {
        if (r->insns[i].addr == base + 0x426D3CA ||
            r->insns[i].addr - base == 0x426D3CA) {
            printf("[*] executed at %llX (rva 0x%llX)\n",
                   (unsigned long long)r->insns[i].addr,
                   (unsigned long long)(r->insns[i].addr - base));
            break;
        }
    }
    vmtr_free(r);
    (void)base;
    return 0;
}
