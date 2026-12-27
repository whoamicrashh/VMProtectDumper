#include "vmpdevirt.h"

#ifdef VMP_UNICORN

#include <unicorn/unicorn.h>
#include <unicorn/x86.h>
#include <time.h>

typedef struct {
    uc_engine *uc;
    uc_hook h_code, h_mem, h_insn, h_intr, h_read, h_insn2, h_insn3, h_insn4;
} VmpUc;

int g_vmp_env_read_log = 0;

static void emu_build_fake_dll(VmpEmulator *e, const char *dll_name,
                               DWORD64 base, int img_size);

#define VMP_VEH_RET_MAGIC   0x53000000ULL
#define VMP_VEH_AREA        0x54000000ULL
#define VMP_VEH_STACK_TOP   0x55001000ULL
#define VMP_VEH_MAX         64

static DWORD64 g_veh_handlers[8];
static int g_veh_handlers_n = 0;
static struct {
    int      phase;
    int      count;
    int      h_idx;
    DWORD64  fault_rip;
    DWORD64  fault_addr;
    DWORD64  rec_va;
    DWORD64  ctx_va;
    DWORD64  ptr_va;
    DWORD64  handler;
} g_veh;

static const int g_ctx_regs[16] = {
    UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RBX,
    UC_X86_REG_RSP, UC_X86_REG_RBP, UC_X86_REG_RSI, UC_X86_REG_RDI,
    UC_X86_REG_R8,  UC_X86_REG_R9,  UC_X86_REG_R10, UC_X86_REG_R11,
    UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15
};
static const int g_ctx_off[16] = {
    0x78, 0x80, 0x88, 0x90, 0x98, 0xA0, 0xA8, 0xB0,
    0xB8, 0xC0, 0xC8, 0xD0, 0xD8, 0xE0, 0xE8, 0xF0
};

static void emu_veh_wbytes(uc_engine *uc, DWORD64 va, const void *p, int n)
{
    uc_mem_write(uc, va, p, (size_t)n);
}

static int emu_veh_dispatch(VmpEmulator *e, DWORD64 code,
                            DWORD64 fault_addr, DWORD64 fault_rip)
{
    if (!g_veh_handlers_n || g_veh.count >= VMP_VEH_MAX) return 0;
    uc_engine *uc = ((VmpUc *)e->uc)->uc;
    g_veh.count++;
    g_veh.phase = 1;
    g_veh.h_idx = g_veh_handlers_n - 1;
    g_veh.fault_rip = fault_rip;
    g_veh.fault_addr = fault_addr;
    g_veh.rec_va = VMP_VEH_AREA + 0x1000;
    g_veh.ctx_va = VMP_VEH_AREA + 0x2000;
    g_veh.ptr_va = VMP_VEH_AREA + 0x6100;
    g_veh.handler = g_veh_handlers[g_veh.h_idx];

    if (!vmp_emu_ensure_mem(e, VMP_VEH_AREA, 0x8000)) return 0;

    BYTE rec[0x20];
    memset(rec, 0, sizeof(rec));
    *(DWORD *)rec = (DWORD)code;
    *(DWORD64 *)(rec + 0x10) = fault_addr;
    *(DWORD *)(rec + 0x18) = 2;
    emu_veh_wbytes(uc, g_veh.rec_va, rec, sizeof(rec));

    BYTE *ctx = (BYTE *)calloc(1, 0x4D8);
    if (!ctx) return 0;
    for (int i = 0; i < 16; i++) {
        DWORD64 v = 0;
        uc_reg_read(uc, g_ctx_regs[i], &v);
        *(DWORD64 *)(ctx + g_ctx_off[i]) = v;
    }
    *(DWORD64 *)(ctx + 0xF8) = fault_rip;
    *(DWORD *)(ctx + 0x30) = 0x10003B;
    *(DWORD *)(ctx + 0x3A) = 0x33;
    *(DWORD *)(ctx + 0x3C) = 0x2B;
    DWORD64 fl = 0x202;
    uc_reg_read(uc, UC_X86_REG_EFLAGS, &fl);
    *(DWORD *)(ctx + 0x44) = (DWORD)fl;
    emu_veh_wbytes(uc, g_veh.ctx_va, ctx, 0x4D8);
    free(ctx);

    BYTE ptrs[16];
    *(DWORD64 *)(ptrs + 0) = g_veh.rec_va;
    *(DWORD64 *)(ptrs + 8) = g_veh.ctx_va;
    emu_veh_wbytes(uc, g_veh.ptr_va, ptrs, sizeof(ptrs));

    if (!vmp_emu_ensure_mem(e, VMP_VEH_STACK_TOP - 0x2000, 0x2000)) return 0;
    BYTE magic[8];
    *(DWORD64 *)magic = VMP_VEH_RET_MAGIC;
    emu_veh_wbytes(uc, VMP_VEH_STACK_TOP - 8, magic, 8);
    DWORD64 sp = VMP_VEH_STACK_TOP - 8;
    DWORD64 a0 = g_veh.ptr_va;
    uc_reg_write(uc, UC_X86_REG_RSP, &sp);
    uc_reg_write(uc, UC_X86_REG_RIP, &g_veh.handler);
    uc_reg_write(uc, UC_X86_REG_RCX, &a0);
    return 1;
}

static int emu_veh_restore(VmpEmulator *e, DWORD64 *resume_rip)
{
    uc_engine *uc = ((VmpUc *)e->uc)->uc;
    BYTE ctx[0x4D8];
    if (uc_mem_read(uc, g_veh.ctx_va, ctx, sizeof(ctx)) != UC_ERR_OK) return 0;
    for (int i = 0; i < 16; i++) {
        DWORD64 v = *(DWORD64 *)(ctx + g_ctx_off[i]);
        uc_reg_write(uc, g_ctx_regs[i], &v);
    }
    DWORD64 fl = *(DWORD *)(ctx + 0x44);
    uc_reg_write(uc, UC_X86_REG_EFLAGS, &fl);
    *resume_rip = *(DWORD64 *)(ctx + 0xF8);
    return 1;
}


typedef struct {
    DWORD64 addr;
    DWORD64 val;
    int count;
} VmpEnvRead;
static VmpEnvRead g_env_reads[8192];
static int g_env_read_count = 0;
static DWORD64 g_heap_bump = 0;

static DWORD64 g_dyn_pages[4096];
static int g_dyn_page_count = 0;

static void dyn_page_note(DWORD64 page)
{
    for (int i = 0; i < g_dyn_page_count; i++)
        if (g_dyn_pages[i] == page) return;
    if (g_dyn_page_count < 4096) g_dyn_pages[g_dyn_page_count++] = page;
}

static int dyn_page_is(DWORD64 addr)
{
    for (int i = 0; i < g_dyn_page_count; i++)
        if (addr >= g_dyn_pages[i] && addr < g_dyn_pages[i] + 0x10000) return 1;
    return 0;
}

static const int g_reg_map[16] = {
    UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDX,
    UC_X86_REG_RSI, UC_X86_REG_RDI, UC_X86_REG_RBP, UC_X86_REG_RSP,
    UC_X86_REG_R8,  UC_X86_REG_R9,  UC_X86_REG_R10, UC_X86_REG_R11,
    UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15
};

static const char *g_reg_names[17] = {
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "rip"
};

static char g_create_err[192];

static void wrq(VmpEmulator *e, DWORD64 addr, DWORD64 v)
{
    uc_mem_write(((VmpUc *)e->uc)->uc, addr, &v, 8);
}

static void emu_write_utf16(uc_engine *uc, DWORD64 addr, const char *s, int double_nul)
{
    for (const char *p = s; *p; p++, addr += 2) {
        WORD w = (WORD)(unsigned char)*p;
        uc_mem_write(uc, addr, &w, 2);
    }
    WORD nul = 0;
    uc_mem_write(uc, addr, &nul, 2);
    addr += 2;
    if (double_nul) uc_mem_write(uc, addr, &nul, 2);
}

static void wrq_at(uc_engine *uc, DWORD64 addr, DWORD64 v)
{
    uc_mem_write(uc, addr, &v, 8);
}

static void wrstr_utf16(uc_engine *uc, DWORD64 addr, const char *s)
{
    for (; *s; s++, addr += 2) {
        WORD w = (WORD)(unsigned char)*s;
        uc_mem_write(uc, addr, &w, 2);
    }
    WORD z = 0;
    uc_mem_write(uc, addr, &z, 2);
}

static void emu_build_fake_env(VmpEmulator *e)
{
    uc_engine *uc = ((VmpUc *)e->uc)->uc;

    uc_mem_map(uc, VMP_FAKE_HEAP, VMP_FAKE_HEAP_SIZE, UC_PROT_ALL);
    uc_mem_map(uc, VMP_FAKE_STACK - VMP_FAKE_STACK_SIZE, VMP_FAKE_STACK_SIZE * 2, UC_PROT_ALL);
    uc_mem_map(uc, VMP_FAKE_TEB, (DWORD64)VMP_TIB_SIZE * 8, UC_PROT_ALL);
    uc_mem_map(uc, VMP_FAKE_LDR + 0x10000, 0x10000, UC_PROT_ALL);

    wrq(e, VMP_FAKE_TEB, VMP_FAKE_TEB);
    wrq(e, VMP_FAKE_TEB + 0x08, VMP_FAKE_STACK);
    wrq(e, VMP_FAKE_TEB + 0x10, VMP_FAKE_STACK - VMP_FAKE_STACK_SIZE);
    wrq(e, VMP_FAKE_TEB + 0x30, VMP_FAKE_TEB);
    wrq(e, VMP_FAKE_TEB + 0x38, 0);
    wrq(e, VMP_FAKE_TEB + 0x40, 0x1234);
    wrq(e, VMP_FAKE_TEB + 0x48, 0x5678);
    wrq(e, VMP_FAKE_TEB + 0x58, VMP_FAKE_TEB + 0x8000);
    wrq(e, VMP_FAKE_TEB + 0x60, VMP_FAKE_PEB);

    DWORD64 tls_array = VMP_FAKE_TEB + 0x8000;
    wrq_at(uc, tls_array, VMP_FAKE_TEB + 0x9000);

    wrq_at(uc, VMP_FAKE_PEB + 0x10, e->img.image_base);
    wrq_at(uc, VMP_FAKE_PEB + 0x18, VMP_FAKE_LDR);
    wrq_at(uc, VMP_FAKE_PEB + 0x20, VMP_FAKE_LDR + 0x8000);
    BYTE zero = 0;
    uc_mem_write(uc, VMP_FAKE_PEB + 0x02, &zero, 1);
    DWORD ngf = 0;
    uc_mem_write(uc, VMP_FAKE_PEB + 0xBC, &ngf, 4);
    DWORD64 zero64 = 0;
    uc_mem_write(uc, VMP_FAKE_PEB + 0x68, &zero64, 8);
    DWORD ncpu = 4;
    uc_mem_write(uc, VMP_FAKE_PEB + 0xB4, &ncpu, 4);

    wrq_at(uc, VMP_FAKE_LDR + 0x0C, 0x30);
    wrq_at(uc, VMP_FAKE_LDR + 0x10, 1);

    struct { DWORD64 base; DWORD size; const char *full; const char *base_name; } mods[3];
    mods[0].base = e->img.image_base;
    mods[0].size = e->img.size_of_image;
    mods[0].full = "C:\\test\\target.exe";
    mods[0].base_name = "target.exe";
    mods[1].base = VMP_FAKE_NTDLL_BASE;
    mods[1].size = 0x40000;
    mods[1].full = "C:\\Windows\\System32\\ntdll.dll";
    mods[1].base_name = "ntdll.dll";
    mods[2].base = VMP_FAKE_K32_BASE;
    mods[2].size = 0x40000;
    mods[2].full = "C:\\Windows\\System32\\kernel32.dll";
    mods[2].base_name = "kernel32.dll";




    DWORD64 m[3];
    for (int i = 0; i < 3; i++)
        m[i] = VMP_FAKE_LDR + 0x1000 + (DWORD64)i * 0x200;
    DWORD64 heads[3] = { VMP_FAKE_LDR + 0x18, VMP_FAKE_LDR + 0x28,
                         VMP_FAKE_LDR + 0x38 };
    for (int i = 0; i < 3; i++) {
        for (int l = 0; l < 3; l++) {
            DWORD64 link = m[i] + (DWORD64)l * 0x10;
            DWORD64 next = (i < 2) ? m[i + 1] + (DWORD64)l * 0x10 : heads[l];
            DWORD64 prev = (i > 0) ? m[i - 1] + (DWORD64)l * 0x10 : heads[l];
            wrq_at(uc, link, next);
            wrq_at(uc, link + 8, prev);
        }
        wrq_at(uc, m[i] + 0x30, mods[i].base);
        wrq_at(uc, m[i] + 0x38, mods[i].base + 0x1000);
        wrq_at(uc, m[i] + 0x40, mods[i].size);
        DWORD64 full_str = m[i] + 0x100;
        DWORD64 base_str = m[i] + 0x180;
        wrstr_utf16(uc, full_str, mods[i].full);
        wrstr_utf16(uc, base_str, mods[i].base_name);
        WORD flen = (WORD)strlen(mods[i].full) * 2;
        WORD blen = (WORD)strlen(mods[i].base_name) * 2;
        uc_mem_write(uc, m[i] + 0x48, &flen, 2);
        uc_mem_write(uc, m[i] + 0x4A, &flen, 2);
        wrq_at(uc, m[i] + 0x50, full_str);
        uc_mem_write(uc, m[i] + 0x58, &blen, 2);
        uc_mem_write(uc, m[i] + 0x5A, &blen, 2);
        wrq_at(uc, m[i] + 0x60, base_str);
    }
    for (int l = 0; l < 3; l++) {
        wrq_at(uc, heads[l], m[0] + (DWORD64)l * 0x10);
        wrq_at(uc, heads[l] + 8, m[2] + (DWORD64)l * 0x10);
    }
    vmp_mod_reset();
    vmp_mod_add("target.exe", e->img.image_base);
    vmp_mod_add("ntdll.dll", VMP_FAKE_NTDLL_BASE);
    vmp_mod_add("kernel32.dll", VMP_FAKE_K32_BASE);

    DWORD64 pp = VMP_FAKE_LDR + 0x8000;
    DWORD64 img_path = VMP_FAKE_LDR + 0x8800;
    DWORD64 cmd_line = VMP_FAKE_LDR + 0x8A00;
    DWORD64 env_block = VMP_FAKE_LDR + 0x8C00;
    wrstr_utf16(uc, img_path, "C:\\test\\target.exe");
    wrstr_utf16(uc, cmd_line, "\"C:\\test\\target.exe\" ");
    wrq_at(uc, pp + 0x00, 0x2E0);
    wrq_at(uc, pp + 0x08, 0x2D0);
    wrq_at(uc, pp + 0x70, img_path);
    wrq_at(uc, pp + 0x78, cmd_line);
    wrq_at(uc, pp + 0x80, env_block);

    DWORD64 gs = VMP_FAKE_TEB;
    uc_reg_write(uc, UC_X86_REG_GS_BASE, &gs);

    emu_build_fake_dll(e, "ntdll.dll", VMP_FAKE_NTDLL_BASE, 0x40000);
    emu_build_fake_dll(e, "kernel32.dll", VMP_FAKE_K32_BASE, 0x40000);

    uc_mem_map(uc, 0x7FFE0000ULL, 0x4000, UC_PROT_ALL);
    wrq_at(uc, 0x7FFE0004ULL, 0x0FA00000ULL);
    wrq_at(uc, 0x7FFE0030ULL, 0x00001E9C5B8000ULL);
    wrq_at(uc, 0x7FFE0038ULL, 0x00001E9C5C1000ULL);
    wrq_at(uc, 0x7FFE0140ULL, 0x01D6B4E5BC4D1000ULL);
    wrq_at(uc, 0x7FFE0300ULL, 0x7FFE0310ULL);
    wrq_at(uc, 0x7FFE3200ULL, 0x00000000E5B0000ULL);
    wrq_at(uc, 0x7FFE3300ULL, 0x7FFE0330ULL);
    wrq_at(uc, 0x7FFE3380ULL, 0x00000B572418000ULL);
    wrq_at(uc, 0x7FFE3388ULL, 0x00000B572419000ULL);
}

static void emu_wbytes(uc_engine *uc, DWORD64 va, const void *p, int n)
{
    uc_mem_write(uc, va, p, (size_t)n);
}

static void emu_build_fake_dll(VmpEmulator *e, const char *dll_name,
                               DWORD64 base, int img_size)
{
    uc_engine *uc = ((VmpUc *)e->uc)->uc;
    uc_mem_map(uc, base, (DWORD64)img_size, UC_PROT_ALL);

    int n = 0;
    DWORD64 stubs[256];
    const char *names[256];
    for (int i = 0; i < e->api.count && n < 256; i++) {
        if (_stricmp_null_safe(e->api.e[i].dll, dll_name) != 0) continue;
        stubs[n] = e->api.e[i].addr;
        names[n] = e->api.e[i].func;
        n++;
    }

    BYTE *m = (BYTE *)calloc(1, 0x8000);
    if (!m) return;

    m[0] = 'M';
    m[1] = 'Z';
    *(DWORD *)(m + 0x3C) = 0x80;
    *(DWORD *)(m + 0x80) = 0x00004550;
    *(WORD *)(m + 0x84) = 0x8664;
    *(WORD *)(m + 0x94) = 0xF0;
    *(WORD *)(m + 0x96) = 0x2022;

    BYTE *opt = m + 0x98;
    *(WORD *)(opt + 0) = 0x20B;
    *(DWORD *)(opt + 16) = 0x1000;
    *(DWORD *)(opt + 20) = 0x1000;
    *(DWORD64 *)(opt + 24) = base;
    *(DWORD *)(opt + 32) = 0x1000;
    *(DWORD *)(opt + 36) = 0x200;
    *(DWORD *)(opt + 56) = (DWORD)img_size;
    *(DWORD *)(opt + 60) = 0x400;
    *(WORD *)(opt + 68) = 3;
    *(DWORD *)(opt + 92) = 16;
    *(DWORD *)(opt + 108) = 1;
    *(DWORD *)(opt + 112) = 0x2000;
    *(DWORD *)(opt + 116) = 0x400 + (DWORD)n * 14;

    memcpy(m + 0x188, ".text", 6);
    *(DWORD *)(m + 0x188 + 8) = (DWORD)img_size - 0x1000;
    *(DWORD *)(m + 0x188 + 12) = 0x1000;
    *(DWORD *)(m + 0x188 + 16) = (DWORD)img_size - 0x1000;
    *(DWORD *)(m + 0x188 + 20) = 0x400;
    *(DWORD *)(m + 0x188 + 36) = 0x60000020;

    BYTE *dir = m + 0x2000;
    *(DWORD *)(dir + 0x0C) = 0x3000;
    *(DWORD *)(dir + 0x10) = 1;
    *(DWORD *)(dir + 0x14) = (DWORD)n;
    *(DWORD *)(dir + 0x18) = (DWORD)n;
    *(DWORD *)(dir + 0x1C) = 0x2100;
    *(DWORD *)(dir + 0x20) = 0x2100 + (DWORD)n * 4;
    *(DWORD *)(dir + 0x24) = 0x2100 + (DWORD)n * 8;

    DWORD strofs = 0x3000;
    snprintf((char *)m + strofs, 0x8000 - strofs, "%s", dll_name);
    strofs += (DWORD)strlen(dll_name) + 1;
    DWORD *farr = (DWORD *)(m + 0x2100);
    DWORD *narr = (DWORD *)(m + 0x2100 + (DWORD)n * 4);
    WORD *oarr = (WORD *)(m + 0x2100 + (DWORD)n * 8);
    for (int i = 0; i < n; i++) {
        farr[i] = (DWORD)(stubs[i] - base);
        narr[i] = strofs;
        oarr[i] = (WORD)i;
        snprintf((char *)m + strofs, 0x8000 - strofs, "%s", names[i]);
        strofs += (DWORD)strlen(names[i]) + 1;
    }
    emu_wbytes(uc, base, m, 0x8000);
    free(m);

    BYTE rets[16];
    memset(rets, 0xC3, sizeof(rets));
    for (int i = 0; i < n; i++) {
        if (stubs[i] >= base && stubs[i] + 16 <= base + (DWORD64)img_size)
            emu_wbytes(uc, stubs[i], rets, 16);
    }
}

static void emu_map_image(VmpEmulator *e)
{
    uc_engine *uc = ((VmpUc *)e->uc)->uc;
    VmpImage *img = &e->img;
    DWORD64 base = img->image_base;

    uc_mem_map(uc, base, (DWORD64)img->size_of_image + 0x10000, UC_PROT_ALL);
    DWORD hdr = img->size_of_headers;
    if ((size_t)hdr > img->size) hdr = (DWORD)img->size;
    uc_mem_write(uc, base, img->data, hdr);

    for (int i = 0; i < img->sec_count; i++) {
        VmpSection *s = &img->secs[i];
        if (s->raw_size == 0 || s->raw_ptr >= img->size) continue;
        DWORD64 va = base + s->rva;
        DWORD raw = s->raw_size;
        if ((size_t)s->raw_ptr + raw > img->size) raw = (DWORD)(img->size - s->raw_ptr);
        uc_mem_write(uc, va, img->data + s->raw_ptr, raw);
    }
}

static void emu_fill_iat(VmpEmulator *e)
{
    VmpImportSlot slots[VMP_MAX_IMPORTS];
    int n = vmp_image_imports(&e->img, slots, VMP_MAX_IMPORTS);
    for (int i = 0; i < n; i++) {
        DWORD64 addr = vmp_api_resolve(&e->api, slots[i].dll, slots[i].func);
        if (!addr) addr = vmp_api_add(&e->api, slots[i].dll, slots[i].func);
        if (slots[i].slot_rva) wrq(e, e->img.image_base + slots[i].slot_rva, addr);
    }
}

static void emu_api_dispatch(VmpEmulator *e, DWORD64 address)
{
    uc_engine *uc = ((VmpUc *)e->uc)->uc;
    VmpApiEntry *api = vmp_api_by_addr(&e->api, address);
    if (!api) return;

    DWORD64 rsp = 0, args[4];
    uc_reg_read(uc, UC_X86_REG_RSP, &rsp);
    const int argregs[4] = { UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9 };
    for (int i = 0; i < 4; i++) uc_reg_read(uc, argregs[i], &args[i]);

    if (e->stats->api_count < VMP_API_CALL_CAP) {
        VmpApiCall *call = &e->stats->api_calls[e->stats->api_count++];
        snprintf(call->api, sizeof(call->api), "%s!%s", api->dll, api->func);
        for (int i = 0; i < 4; i++) call->args[i] = args[i];
    }
    printf("[api] %s!%s args=%llX %llX %llX %llX\n", api->dll, api->func,
           (unsigned long long)args[0], (unsigned long long)args[1],
           (unsigned long long)args[2], (unsigned long long)args[3]);

    if (vmp_api_is_exit(api->func)) {
        snprintf(e->stats->stop_reason, sizeof(e->stats->stop_reason),
                 "exit@%llX via %s!%s arg=%llX",
                 (unsigned long long)address, api->dll, api->func,
                 (unsigned long long)args[0]);
        uc_emu_stop(uc);
        return;
    }

    DWORD64 rax = 0;
    if (!strcmp(api->func, "AddVectoredExceptionHandler")) {
        if (args[1] > 0x10000 && g_veh_handlers_n < 8)
            g_veh_handlers[g_veh_handlers_n++] = args[1];
        rax = args[1];
    } else if (!strcmp(api->func, "RemoveVectoredExceptionHandler")) {
        for (int i = 0; i < g_veh_handlers_n; i++) {
            if (g_veh_handlers[i] == args[0]) {
                for (int j = i; j + 1 < g_veh_handlers_n; j++)
                    g_veh_handlers[j] = g_veh_handlers[j + 1];
                g_veh_handlers_n--;
                break;
            }
        }
        rax = 1;
    } else if (strcmp(api->func, "GetProcAddress") == 0 && args[1] > 0x10000) {
        char fname[256];
        fname[0] = '\0';
        for (int i = 0; i < (int)sizeof(fname) - 1; i++) {
            BYTE b;
            if (uc_mem_read(uc, args[1] + (DWORD64)i, &b, 1) != UC_ERR_OK) break;
            fname[i] = (char)b;
            if (!b) break;
        }
        const char *dll = vmp_mod_name(args[0]);
        if (!dll) dll = "kernel32.dll";
        rax = vmp_api_resolve(&e->api, dll, fname);
        if (!rax && fname[0]) {
            rax = vmp_api_add(&e->api, dll, fname);
            if (rax) {
                BYTE ret = 0xC3;
                if (vmp_emu_ensure_mem(e, rax, 1))
                    vmp_emu_write_mem(e, rax, &ret, 1);
            }
        }
        if (!rax) rax = 1;
    } else if (!strcmp(api->func, "LoadLibraryA") ||
               !strcmp(api->func, "LoadLibraryW") ||
               !strcmp(api->func, "GetModuleHandleA") ||
               !strcmp(api->func, "GetModuleHandleW")) {
        int wide = api->func[strlen(api->func) - 1] == 'W';
        char modn[64];
        modn[0] = '\0';
        int ok = 0;
        if (!args[0]) {
            rax = e->img.image_base;
        } else {
            for (int i = 0; i < (int)sizeof(modn) - 1; i++) {
                if (wide) {
                    WORD w;
                    if (uc_mem_read(uc, args[0] + (DWORD64)i * 2, &w, 2) != UC_ERR_OK) break;
                    modn[i] = (char)(w & 0xFF);
                    if (!w) { ok = 1; break; }
                } else {
                    BYTE b;
                    if (uc_mem_read(uc, args[0] + (DWORD64)i, &b, 1) != UC_ERR_OK) break;
                    modn[i] = (char)b;
                    if (!b) { ok = 1; break; }
                }
            }
            if (ok) {
                char bn[64];
                const char *sl = strrchr(modn, '\\');
                const char *sl2 = strrchr(modn, '/');
                const char *p = sl > sl2 ? sl + 1 : (sl2 ? sl2 + 1 : modn);
                snprintf(bn, sizeof(bn), "%s", p);
                rax = vmp_mod_base(bn);
                if (!rax && (api->func[0] == 'L')) {
                    rax = vmp_mod_next_base();
                    emu_build_fake_dll(e, bn, rax, 0x40000);
                    vmp_mod_add(bn, rax);
                }
                if (!rax) rax = 1;
            } else {
                rax = 1;
            }
        }
    } else if (!strcmp(api->func, "HeapAlloc") ||
               !strcmp(api->func, "RtlAllocateHeap")) {
        if (!g_heap_bump) g_heap_bump = VMP_FAKE_HEAP + 0x100000ULL;
        rax = (g_heap_bump + 0xF) & ~0xFULL;
        DWORD64 grow = (args[2] + 0xFFFULL) & ~0xFFFULL;
        g_heap_bump = rax + grow + 0x100ULL;
        if (!vmp_emu_ensure_mem(e, rax, (int)(grow ? grow : 0x1000))) rax = 0;
    } else if (!strcmp(api->func, "VirtualAlloc") ||
               !strcmp(api->func, "NtAllocateVirtualMemory")) {
        if (!g_heap_bump) g_heap_bump = VMP_FAKE_HEAP + 0x100000ULL;
        rax = (g_heap_bump + 0xFFFULL) & ~0xFFFULL;
        DWORD64 grow = (args[1] + 0xFFFFFULL) & ~0xFFFFFULL;
        if (grow < 0x10000) grow = 0x10000;
        g_heap_bump = rax + grow + 0x1000ULL;
        if (!vmp_emu_ensure_mem(e, rax, 1)) rax = 0;
    } else {
        rax = (DWORD64)(int)vmp_api_ret_value(api->func);
    }
    uc_reg_write(uc, UC_X86_REG_RAX, &rax);

    DWORD64 ret_addr = 0;
    if (uc_mem_read(uc, rsp, &ret_addr, 8) == UC_ERR_OK) {
        DWORD64 new_rsp = rsp + 8;
        uc_reg_write(uc, UC_X86_REG_RSP, &new_rsp);
        uc_reg_write(uc, UC_X86_REG_RIP, &ret_addr);
    } else {
        snprintf(e->stats->stop_reason, sizeof(e->stats->stop_reason),
                 "api stack corrupt @ %s", api->func);
        uc_emu_stop(uc);
    }
}

static void emu_trace_insn(VmpEmulator *e, DWORD64 address, const BYTE *bytes, int len)
{
    VmpStats *st = e->stats;
    VmpTraceInsn *slot;
    if (st->trace_count < VMP_TRACE_CAP) {
        slot = &st->trace[st->trace_count];
        st->trace_count++;
        st->trace_pos = st->trace_count % VMP_TRACE_CAP;
    } else {
        slot = &st->trace[st->trace_pos];
        st->trace_pos = (st->trace_pos + 1) % VMP_TRACE_CAP;
    }
    slot->addr = address;
    slot->len = (BYTE)(len > 15 ? 15 : len);
    memset(slot->bytes, 0, 15);
    memcpy(slot->bytes, bytes, slot->len);
}

static int emu_in_original_text(VmpEmulator *e, DWORD64 va)
{
    DWORD rva = (DWORD)(va - e->img.image_base);
    if (rva >= e->img.size_of_image) return 0;
    for (int i = 0; i < e->img.sec_count; i++) {
        VmpSection *s = &e->img.secs[i];
        if (strcmp(s->name, ".text") != 0) continue;
        if (rva >= s->rva && rva < s->rva + s->vsize) return 1;
    }
    return 0;
}

static void emu_hook_cpuid(uc_engine *uc, void *ud)
{
    VmpEmulator *e = (VmpEmulator *)ud;
    DWORD64 leaf = 0, sub = 0;
    uc_reg_read(uc, UC_X86_REG_RAX, &leaf);
    uc_reg_read(uc, UC_X86_REG_RCX, &sub);
    DWORD64 a = 0, b = 0, c = 0, d = 0;
    if (leaf == 0) {
        a = 0x16;
        b = 0x756E6547ULL;
        c = 0x6C65746EULL;
        d = 0x49656E69ULL;
    } else if (leaf == 1) {
        a = 0x000306C3;
        b = 0x00100800;
        c = 0x7FFEFBFFULL;
        d = 0xBFEBFBFFULL;
    } else if (leaf == 2) {
        a = 0x76036A01;
        b = 0x00F0B2FF;
        c = 0x00000000;
        d = 0x00CA144C;
    } else if (leaf == 4) {
        a = 0x1C004121;
        b = 0x01C0003F;
        c = 0x0000003F;
        d = 0x00000000;
    } else if (leaf == 5) {
        a = 0x00000040;
        b = 0x00000040;
        c = 0x00000003;
        d = 0x0000000F;
    } else if (leaf == 6) {
        a = 0x00000077;
        b = 0x00000002;
        c = 0x00000009;
        d = 0x00000000;
    } else if (leaf == 7) {
        a = 0x00000000;
        b = 0x00002F9B;
        c = 0x00000000;
        d = 0x00000000;
    } else if (leaf == 0x80000000) {
        a = 0x80000008;
    } else if (leaf == 0x80000001) {
        a = 0x00000000;
        c = 0x00000001;
        d = 0x00100000;
    } else if (leaf == 0x80000002) {
        a = 0x20202020;
        b = 0x492D746E;
        c = 0x6C65746E;
        d = 0x20295228;
    } else if (leaf == 0x80000003) {
        a = 0x65576572;
        b = 0x294D2034;
        c = 0x50432020;
        d = 0x20402055;
    } else if (leaf == 0x80000004) {
        a = 0x30342E33;
        b = 0x007A4847;
        c = 0x00000000;
        d = 0x00000000;
    } else if (leaf == 0x80000008) {
        a = 0x0000302E;
        b = 0x00000000;
        c = 0x00000000;
        d = 0x00000000;
    }
    if (g_vmp_env_read_log)
        printf("[cpuid] leaf=0x%llX sub=0x%llX -> %llX %llX %llX %llX\n",
               (unsigned long long)leaf, (unsigned long long)sub,
               (unsigned long long)a, (unsigned long long)b,
               (unsigned long long)c, (unsigned long long)d);
    uc_reg_write(uc, UC_X86_REG_RAX, &a);
    uc_reg_write(uc, UC_X86_REG_RBX, &b);
    uc_reg_write(uc, UC_X86_REG_RCX, &c);
    uc_reg_write(uc, UC_X86_REG_RDX, &d);
}

static DWORD64 g_rdtsc_val = 0x0000002E9C5B8000ULL;

static void emu_hook_rdtsc(uc_engine *uc, void *ud)
{
    (void)ud;
    g_rdtsc_val += 2139 + (g_rdtsc_val % 613);
    DWORD64 lo = g_rdtsc_val & 0xFFFFFFFFULL;
    DWORD64 hi = g_rdtsc_val >> 32;
    uc_reg_write(uc, UC_X86_REG_RAX, &lo);
    uc_reg_write(uc, UC_X86_REG_RDX, &hi);
}

static void emu_hook_mem_read(uc_engine *uc, uc_mem_type type, DWORD64 address,
                              int size, DWORD64 value, void *ud)
{
    (void)type; (void)value; (void)ud;
    if (!g_vmp_env_read_log) return;
    int in_env = (address >= VMP_FAKE_TEB && address < VMP_FAKE_LDR + 0x20000);
    int in_iat = (address >= ((VmpEmulator *)ud)->img.image_base + VMP_IAT_RVA_DEFAULT &&
                  address < ((VmpEmulator *)ud)->img.image_base + VMP_IAT_RVA_DEFAULT + 0x1000);
    int in_dyn = dyn_page_is(address);
    int in_stack = (address >= VMP_FAKE_STACK - VMP_FAKE_STACK_SIZE &&
                    address < VMP_FAKE_STACK + VMP_FAKE_STACK_SIZE);
    if (!in_env && !in_dyn && !in_stack && !in_iat) return;
    BYTE buf[8];
    memset(buf, 0, sizeof(buf));
    int n = size > 8 ? 8 : size;
    if (uc_mem_read(uc, address, buf, n) != UC_ERR_OK) return;
    DWORD64 val = 0;
    for (int i = 0; i < n; i++)
        val |= (DWORD64)buf[i] << (8 * i);
    for (int i = 0; i < g_env_read_count; i++) {
        if (g_env_reads[i].addr == address) {
            g_env_reads[i].count++;
            g_env_reads[i].val = val;
            return;
        }
    }
    if (g_env_read_count < 8192) {
        g_env_reads[g_env_read_count].addr = address;
        g_env_reads[g_env_read_count].val = val;
        g_env_read_count++;
        g_env_reads[g_env_read_count - 1].count = 1;
    }
}

static void emu_hook_code(uc_engine *uc, DWORD64 address, uint32_t size, void *ud)
{
    VmpEmulator *e = (VmpEmulator *)ud;
    e->stats->insns++;

    if (e->live_mode && !e->orig_code_entry_valid && emu_in_original_text(e, address)) {
        e->orig_code_entry = address;
        e->orig_code_entry_valid = 1;
        printf("[+] original code entry reached at RVA 0x%llX\n",
               (unsigned long long)(address - e->img.image_base));
    }

    if (e->stats->insns > e->max_steps) {
        snprintf(e->stats->stop_reason, sizeof(e->stats->stop_reason), "max_steps");
        uc_emu_stop(uc);
        return;
    }

    BYTE buf[15];
    int len = size < 15 ? (int)size : 15;
    if (uc_mem_read(uc, address, buf, len) == UC_ERR_OK)
        emu_trace_insn(e, address, buf, len);

    if (vmp_api_by_addr(&e->api, address)) {
        emu_api_dispatch(e, address);
        return;
    }
}

static bool emu_hook_mem_invalid(uc_engine *uc, uc_mem_type type, DWORD64 address,
                                 int size, DWORD64 value, void *ud)
{
    VmpEmulator *e = (VmpEmulator *)ud;
    (void)size;
    (void)value;
    if (address < 0x10000) {
        DWORD64 rip = 0;
        uc_reg_read(uc, UC_X86_REG_RIP, &rip);
        if (emu_veh_dispatch(e, 0xC0000005ULL, address, rip))
            return false;
        snprintf(e->stats->stop_reason, sizeof(e->stats->stop_reason),
                 "null-page access %llX rip=%llX",
                 (unsigned long long)address, (unsigned long long)rip);
        uc_emu_stop(uc);
        return false;
    }
    DWORD64 page = address & ~0xFFFFULL;
    if (uc_mem_map(uc, page, 0x10000, UC_PROT_ALL) == UC_ERR_OK) {
        dyn_page_note(page);
        return true;
    }
    page = address & ~0xFFFULL;
    if (uc_mem_map(uc, page, 0x1000, UC_PROT_ALL) == UC_ERR_OK) {
        dyn_page_note(page);
        return true;
    }
    snprintf(e->stats->stop_reason, sizeof(e->stats->stop_reason),
             "mem %d unmapped %llX", (int)type, (unsigned long long)address);
    uc_emu_stop(uc);
    return false;
}

static void emu_hook_insn_invalid(uc_engine *uc, void *ud)
{
    VmpEmulator *e = (VmpEmulator *)ud;
    DWORD64 rip = 0;
    uc_reg_read(uc, UC_X86_REG_RIP, &rip);
    if (emu_veh_dispatch(e, 0xC000001DULL, rip, rip))
        return;
    BYTE buf[8] = {0};
    uc_mem_read(uc, rip, buf, 8);
    snprintf(e->stats->stop_reason, sizeof(e->stats->stop_reason),
             "invalid insn %02X%02X%02X%02X%02X%02X%02X%02X @ %llX",
             buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
             (unsigned long long)rip);
    uc_emu_stop(uc);
}

static void emu_hook_intr(uc_engine *uc, uint32_t intno, void *ud)
{
    VmpEmulator *e = (VmpEmulator *)ud;
    e->stats->exceptions++;
    if (intno == 0x03) {
        DWORD64 rip = 0;
        uc_reg_read(uc, UC_X86_REG_RIP, &rip);
        rip += 1;
        uc_reg_write(uc, UC_X86_REG_RIP, &rip);
        return;
    }
    DWORD64 rip = 0;
    uc_reg_read(uc, UC_X86_REG_RIP, &rip);
    snprintf(e->stats->stop_reason, sizeof(e->stats->stop_reason),
             "int %u @ %llX", (unsigned)intno, (unsigned long long)rip);
}

int vmp_emu_available(void)
{
    return 1;
}

VmpEmulator *vmp_emu_create(const char *pe_path, DWORD64 max_steps)
{
    VmpEmulator *e = (VmpEmulator *)calloc(1, sizeof(VmpEmulator));
    if (!e) {
        snprintf(g_create_err, sizeof(g_create_err), "out of memory");
        return NULL;
    }
    g_create_err[0] = '\0';

    e->stats = (VmpStats *)calloc(1, sizeof(VmpStats));
    if (!e->stats) {
        snprintf(g_create_err, sizeof(g_create_err), "out of memory");
        vmp_emu_destroy(e);
        return NULL;
    }
    e->max_steps = max_steps;

    if (!vmp_image_load(&e->img, pe_path)) {
        snprintf(g_create_err, sizeof(g_create_err), "cannot parse PE: %s", pe_path);
        vmp_emu_destroy(e);
        return NULL;
    }
    if (e->img.machine != 0x8664) {
        snprintf(g_create_err, sizeof(g_create_err),
                 "x64 targets only, machine=0x%04X", e->img.machine);
        vmp_emu_destroy(e);
        return NULL;
    }

    VmpUc *u = (VmpUc *)calloc(1, sizeof(VmpUc));
    if (!u) {
        snprintf(g_create_err, sizeof(g_create_err), "out of memory");
        vmp_emu_destroy(e);
        return NULL;
    }
    e->uc = u;

    uc_err err = uc_open(UC_ARCH_X86, UC_MODE_64, &u->uc);
    if (err != UC_ERR_OK) {
        snprintf(g_create_err, sizeof(g_create_err), "uc_open: %s", uc_strerror(err));
        vmp_emu_destroy(e);
        return NULL;
    }

    vmp_api_init(&e->api);
    emu_build_fake_env(e);
    emu_map_image(e);
    emu_fill_iat(e);

    uc_hook_add(u->uc, &u->h_code, UC_HOOK_CODE, emu_hook_code, e, 1, 0);
    uc_hook_add(u->uc, &u->h_mem, UC_HOOK_MEM_INVALID, emu_hook_mem_invalid, e, 1, 0);
    uc_hook_add(u->uc, &u->h_insn, UC_HOOK_INSN_INVALID, emu_hook_insn_invalid, e, 1, 0);
    uc_hook_add(u->uc, &u->h_intr, UC_HOOK_INTR, emu_hook_intr, e, 1, 0);
    uc_hook_add(u->uc, &u->h_read, UC_HOOK_MEM_READ, emu_hook_mem_read, e, 1, 0);
    uc_hook_add(u->uc, &u->h_insn2, UC_HOOK_INSN, emu_hook_cpuid, e, 1, 0, UC_X86_INS_CPUID);
    uc_hook_add(u->uc, &u->h_insn3, UC_HOOK_INSN, emu_hook_rdtsc, e, 1, 0, UC_X86_INS_RDTSC);
    uc_hook_add(u->uc, &u->h_insn4, UC_HOOK_INSN, emu_hook_rdtsc, e, 1, 0, UC_X86_INS_RDTSCP);
    return e;
}


void vmp_emu_env_reads_dump(void)
{
    for (int i = 0; i < g_env_read_count; i++)
        printf("[env read] 0x%llX = 0x%llX x%d\n",
               (unsigned long long)g_env_reads[i].addr,
               (unsigned long long)g_env_reads[i].val, g_env_reads[i].count);
    printf("[env read] total %d unique addresses, %d dynamic pages\n",
           g_env_read_count, g_dyn_page_count);
}

const char *vmp_emu_error(const VmpEmulator *e)
{
    return e ? e->err : g_create_err;
}

void *vmp_emu_uc_handle(VmpEmulator *e)
{
    if (!e || !e->uc) return NULL;
    return ((VmpUc *)e->uc)->uc;
}

void vmp_emu_destroy(VmpEmulator *e)
{
    if (!e) return;
    if (e->uc) {
        VmpUc *u = (VmpUc *)e->uc;
        if (u->uc) uc_close(u->uc);
        free(u);
    }
    vmp_image_free(&e->img);
    free(e->stats);
    free(e);
}

int vmp_emu_read_mem(VmpEmulator *e, DWORD64 addr, void *buf, size_t n)
{
    if (!e || !e->uc) return 0;
    return uc_mem_read(((VmpUc *)e->uc)->uc, addr, buf, n) == UC_ERR_OK;
}

int vmp_emu_write_mem(VmpEmulator *e, DWORD64 addr, const void *buf, size_t n)
{
    if (!e || !e->uc) return 0;
    return uc_mem_write(((VmpUc *)e->uc)->uc, addr, buf, n) == UC_ERR_OK;
}

int vmp_emu_reg64(VmpEmulator *e, int idx, DWORD64 *out)
{
    if (!e || !e->uc || idx < 0 || idx > 15) return 0;
    DWORD64 v = 0;
    if (uc_reg_read(((VmpUc *)e->uc)->uc, g_reg_map[idx], &v) != UC_ERR_OK) return 0;
    *out = v;
    return 1;
}

int vmp_emu_gs_base(VmpEmulator *e, DWORD64 *out)
{
    if (!e || !e->uc) return 0;
    DWORD64 v = 0;
    if (uc_reg_read(((VmpUc *)e->uc)->uc, UC_X86_REG_GS_BASE, &v) != UC_ERR_OK) return 0;
    *out = v;
    return 1;
}

int vmp_emu_regs(VmpEmulator *e, DWORD64 out[17])
{
    if (!e || !e->uc) return 0;
    for (int i = 0; i < 16; i++)
        uc_reg_read(((VmpUc *)e->uc)->uc, g_reg_map[i], &out[i]);
    uc_reg_read(((VmpUc *)e->uc)->uc, UC_X86_REG_RIP, &out[16]);
    return 1;
}

int vmp_emu_set_regs(VmpEmulator *e, const DWORD64 in[17])
{
    if (!e || !e->uc) return 0;
    for (int i = 0; i < 16; i++)
        uc_reg_write(((VmpUc *)e->uc)->uc, g_reg_map[i], (void *)&in[i]);
    uc_reg_write(((VmpUc *)e->uc)->uc, UC_X86_REG_RIP, (void *)&in[16]);
    return 1;
}




static const int g_intel_regs[16] = {
    UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RBX,
    UC_X86_REG_RSP, UC_X86_REG_RBP, UC_X86_REG_RSI, UC_X86_REG_RDI,
    UC_X86_REG_R8,  UC_X86_REG_R9,  UC_X86_REG_R10, UC_X86_REG_R11,
    UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15
};

int vmp_emu_set_regs_intel(VmpEmulator *e, const DWORD64 in[16])
{
    if (!e || !e->uc) return 0;
    for (int i = 0; i < 16; i++)
        uc_reg_write(((VmpUc *)e->uc)->uc, g_intel_regs[i], (void *)&in[i]);
    return 1;
}

int vmp_emu_get_regs_intel(VmpEmulator *e, DWORD64 out[16])
{
    if (!e || !e->uc) return 0;
    for (int i = 0; i < 16; i++)
        uc_reg_read(((VmpUc *)e->uc)->uc, g_intel_regs[i], &out[i]);
    return 1;
}

int vmp_emu_ensure_mem(VmpEmulator *e, DWORD64 addr, size_t n)
{
    if (!e || !e->uc) return 0;
    uc_engine *uc = ((VmpUc *)e->uc)->uc;
    if (n == 0) return 1;
    DWORD64 p = addr & ~0xFFFFULL;
    DWORD64 end = ((addr + n + 0xFFFFULL) & ~0xFFFFULL) - 0x10000ULL;
    for (; p <= end; p += 0x10000ULL) {
        BYTE probe;
        if (uc_mem_read(uc, p, &probe, 1) == UC_ERR_OK) continue;
        if (uc_mem_map(uc, p, 0x10000, UC_PROT_ALL) != UC_ERR_OK) return 0;
    }
    return 1;
}

const char *vmp_emu_reg_name(int idx)
{
    if (idx < 0 || idx > 16) return "?";
    return g_reg_names[idx];
}

static void emu_rich_stack(VmpEmulator *e, DWORD64 rsp0)
{
    uc_engine *uc = ((VmpUc *)e->uc)->uc;
    emu_write_utf16(uc, VMP_FAKE_HEAP + 0x1000, "C:\\target.exe", 0);
    emu_write_utf16(uc, VMP_FAKE_HEAP + 0x2000, "PATH=C:\\Windows;C:\\", 1);
    BYTE si[18 * 8];
    memset(si, 0, sizeof(si));
    *(DWORD64 *)si = 0x68;
    *(DWORD64 *)(si + 16) = 1;
    uc_mem_write(uc, VMP_FAKE_HEAP + 0x3000, si, sizeof(si));

    wrq(e, rsp0 + 0x08, e->img.image_base);
    wrq(e, rsp0 + 0x10, VMP_FAKE_HEAP + 0x1000);
    wrq(e, rsp0 + 0x18, VMP_FAKE_HEAP + 0x3000);
    wrq(e, rsp0 + 0x20, VMP_FAKE_PEB);
    wrq(e, rsp0 + 0x28, VMP_FAKE_TEB);
}

static void emu_pollute_stack(VmpEmulator *e, DWORD64 rsp0)
{
    uc_engine *uc = ((VmpUc *)e->uc)->uc;
    DWORD64 junk[8];
    junk[0] = rsp0 - 0x88;
    junk[1] = VMP_FAKE_TEB;
    junk[2] = rsp0 - 0x150;
    junk[3] = VMP_FAKE_PEB;
    junk[4] = VMP_FAKE_K32_BASE;
    junk[5] = 0x000001F4;
    junk[6] = rsp0 - 0x2C8;
    junk[7] = VMP_FAKE_NTDLL_BASE;
    BYTE page[4096];
    for (DWORD64 a = (rsp0 - 0x80000) & ~0xFFFULL;
         a < (rsp0 - 0x40) && a >= VMP_FAKE_STACK - VMP_FAKE_STACK_SIZE;
         a += 0x1000) {
        for (int i = 0; i < 4096 / 8; i++)
            memcpy(page + i * 8, &junk[i % 8], 8);
        uc_mem_write(uc, a, page, sizeof(page));
    }
}

static int emu_tls_callbacks(const VmpImage *img, DWORD64 *cbs, int max)
{
    int cb_count = 0;
    int have_dir = 0;
    if (img->dd_tls_rva) {
        DWORD toff;
        if (vmp_image_rva_to_off(img, img->dd_tls_rva, &toff) &&
            (size_t)toff + 40 <= img->size) {
            have_dir = 1;
            DWORD64 cb_array_va = *(DWORD64 *)(img->data + toff + 24);
            if (cb_array_va > img->image_base &&
                cb_array_va < img->image_base + img->size_of_image) {
                DWORD cb_array_rva = (DWORD)(cb_array_va - img->image_base);
                DWORD coff;
                if (vmp_image_rva_to_off(img, cb_array_rva, &coff)) {
                    for (int i = 0; i < max; i++) {
                        if ((size_t)coff + 8 > img->size) break;
                        DWORD64 v = *(DWORD64 *)(img->data + coff);
                        if (!v) break;
                        if (v < img->image_base ||
                            v >= img->image_base + img->size_of_image)
                            break;
                        cbs[cb_count++] = v;
                        coff += 8;
                    }
                }
            }
            /* A present TLS directory means VMP owns TLS. When its callback
               array is corrupted (VMP ultra zeroes it to 1 or similar), the
               real callbacks are virtualized: emulate nothing and do not
               hunt for pseudo-callbacks elsewhere. */
            return cb_count;
        }
    }
    if (have_dir) return 0;

    for (int i = 0; i < img->sec_count; i++) {
        const VmpSection *s = &img->secs[i];
        if (memcmp(s->name, ".~u>", 4) != 0) continue;
        if (s->raw_size < 8 || s->raw_ptr >= img->size) continue;
        DWORD64 raw_len = ((size_t)s->raw_ptr + s->raw_size <= img->size)
                              ? s->raw_size
                              : (DWORD)(img->size - s->raw_ptr);
        for (DWORD64 k = 0; k + 8 <= raw_len && cb_count < max; k += 8) {
            DWORD64 v = *(DWORD64 *)(img->data + s->raw_ptr + (size_t)k);
            if (v == 0) continue;
            if (v < 0x10000000ULL) cbs[cb_count++] = v;
        }
    }
    return cb_count;
}

int vmp_emu_run_tls(VmpEmulator *e, VmpTlsCb *out, int max)
{
    if (!e || !e->uc) return -1;
    uc_engine *uc = ((VmpUc *)e->uc)->uc;
    VmpImage *img = &e->img;
    int count = 0;

    DWORD64 cbs[16];
    int cb_count = emu_tls_callbacks(img, cbs, 16);

    for (int i = 0; i < cb_count && count < max; i++) {
        DWORD64 rva = cbs[i];
        DWORD64 va = (rva < img->size_of_image) ? img->image_base + rva : rva;
        if (va < img->image_base || va >= img->image_base + img->size_of_image) {
            VmpTlsCb *cb = &out[count++];
            cb->rva = rva;
            cb->ok = 0;
            snprintf(cb->err, sizeof(cb->err), "skipped: VA outside image");
            continue;
        }
        DWORD64 rsp0 = VMP_FAKE_STACK - 0x8000;
        uc_reg_write(uc, UC_X86_REG_RSP, &rsp0);
        wrq(e, rsp0, VMP_FAKE_STUB_RET);
        DWORD64 rcx = img->image_base, rdx = 1, r8 = 0, r9 = 0;
        uc_reg_write(uc, UC_X86_REG_RCX, &rcx);
        uc_reg_write(uc, UC_X86_REG_RDX, &rdx);
        uc_reg_write(uc, UC_X86_REG_R8, &r8);
        uc_reg_write(uc, UC_X86_REG_R9, &r9);

        e->stats->stop_reason[0] = '\0';
        /* hard budget: a legit callback is short, a bogus address must not
           turn into an endless zero-page emulation (auto-mapped pages) */
        uc_err err = uc_emu_start(uc, va, VMP_FAKE_STUB_RET, 0, 2000000);

        VmpTlsCb *cb = &out[count++];
        cb->rva = rva;
        cb->ok = (err == UC_ERR_OK);
        if (err != UC_ERR_OK)
            snprintf(cb->err, sizeof(cb->err), "%s%s%s",
                     e->stats->stop_reason[0] ? e->stats->stop_reason : "",
                     e->stats->stop_reason[0] ? " | " : "",
                     uc_strerror(err));
    }
    return count;
}

const char *vmp_emu_run_args(VmpEmulator *e, DWORD64 entry_va, int timeout_s,
                              DWORD64 rcx, DWORD64 rdx, DWORD64 r8, DWORD64 r9,
                              DWORD64 eflags)
{
    if (!e || !e->uc) return "emulator unavailable";
    uc_engine *uc = ((VmpUc *)e->uc)->uc;

    DWORD64 rsp0 = VMP_FAKE_STACK - 0x10000;
    uc_reg_write(uc, UC_X86_REG_RSP, &rsp0);
    wrq(e, rsp0, VMP_FAKE_STUB_RET);
    emu_rich_stack(e, rsp0);
    emu_pollute_stack(e, rsp0);

    uc_reg_write(uc, UC_X86_REG_RCX, &rcx);
    uc_reg_write(uc, UC_X86_REG_RDX, &rdx);
    uc_reg_write(uc, UC_X86_REG_R8, &r8);
    uc_reg_write(uc, UC_X86_REG_R9, &r9);
    DWORD64 rbp = 0, rdi = 0, rsi = 0, rbx = e->img.image_base;
    uc_reg_write(uc, UC_X86_REG_RBP, &rbp);
    uc_reg_write(uc, UC_X86_REG_RDI, &rdi);
    uc_reg_write(uc, UC_X86_REG_RSI, &rsi);
    uc_reg_write(uc, UC_X86_REG_RBX, &rbx);
    if (eflags) {
        uc_reg_write(uc, UC_X86_REG_EFLAGS, (const void *)&eflags);
    }
    return vmp_emu_run_ctx(e, entry_va, timeout_s);
}

const char *vmp_emu_run_ctx(VmpEmulator *e, DWORD64 entry_va, int timeout_s)
{
    /* live context already seeded (regs + stack): no fresh-stack reset here */
    if (!e || !e->uc) return "emulator unavailable";
    uc_engine *uc = ((VmpUc *)e->uc)->uc;

    clock_t t0 = clock();
    e->stats->stop_reason[0] = '\0';
    memset(&g_veh, 0, sizeof(g_veh));
    g_veh_handlers_n = 0;
    DWORD64 usec = timeout_s > 0 ? (DWORD64)timeout_s * 1000000ULL : 0;
    DWORD64 start_va = entry_va;
    uc_err err = UC_ERR_OK;

    for (int round = 0; round < 1024; round++) {
        DWORD64 until = VMP_FAKE_STUB_RET;
        if (g_veh.phase == 1) {
            start_va = g_veh.handler;
            until = VMP_VEH_RET_MAGIC;
            g_veh.phase = 3;
        }
        err = uc_emu_start(uc, start_va, until, usec, 0);

        if (g_veh.phase == 3 && until == VMP_VEH_RET_MAGIC) {
            DWORD64 disp = 0;
            uc_reg_read(uc, UC_X86_REG_RAX, &disp);
            if ((int64_t)disp == -1) {
                DWORD64 resume = g_veh.fault_rip;
                emu_veh_restore(e, &resume);
                g_veh.phase = 0;
                start_va = resume;
                continue;
            }
        }
        if (err != UC_ERR_OK && err != UC_ERR_EXCEPTION) break;
        break;
    }

    e->stats->elapsed_ms = (DWORD64)((double)(clock() - t0) * 1000.0 / CLOCKS_PER_SEC);
    e->stats->veh_count = g_veh.count;

    if (err != UC_ERR_OK && !e->stats->stop_reason[0]) {
        DWORD64 rip = 0;
        uc_reg_read(uc, UC_X86_REG_RIP, &rip);
        snprintf(e->stats->stop_reason, sizeof(e->stats->stop_reason),
                 "uc error: %s @ rip=%llX", uc_strerror(err), (unsigned long long)rip);
    }
    if (!e->stats->stop_reason[0]) {
        DWORD64 rip = 0;
        uc_reg_read(uc, UC_X86_REG_RIP, &rip);
        if (rip == VMP_FAKE_STUB_RET)
            snprintf(e->stats->stop_reason, sizeof(e->stats->stop_reason),
                     "reached FAKE_STUB_RET");
        else
            snprintf(e->stats->stop_reason, sizeof(e->stats->stop_reason), "stopped");
    }
    return e->stats->stop_reason;
}

const char *vmp_emu_run(VmpEmulator *e, DWORD64 entry_va, int timeout_s)
{
    if (!e || !e->uc) return "emulator unavailable";
    uc_engine *uc = ((VmpUc *)e->uc)->uc;

    DWORD64 rsp0 = VMP_FAKE_STACK - 0x10000;
    uc_reg_write(uc, UC_X86_REG_RSP, &rsp0);
    wrq(e, rsp0, VMP_FAKE_STUB_RET);
    emu_rich_stack(e, rsp0);
    emu_pollute_stack(e, rsp0);

    DWORD64 rcx = e->img.image_base, rdx = 0, r8 = 0, r9 = 0;
    uc_reg_write(uc, UC_X86_REG_RCX, &rcx);
    uc_reg_write(uc, UC_X86_REG_RDX, &rdx);
    uc_reg_write(uc, UC_X86_REG_R8, &r8);
    uc_reg_write(uc, UC_X86_REG_R9, &r9);
    DWORD64 rbp = 0, rdi = 0, rsi = 0, rbx = e->img.image_base;
    uc_reg_write(uc, UC_X86_REG_RBP, &rbp);
    uc_reg_write(uc, UC_X86_REG_RDI, &rdi);
    uc_reg_write(uc, UC_X86_REG_RSI, &rsi);
    uc_reg_write(uc, UC_X86_REG_RBX, &rbx);

    clock_t t0 = clock();
    e->stats->stop_reason[0] = '\0';
    memset(&g_veh, 0, sizeof(g_veh));
    g_veh_handlers_n = 0;
    DWORD64 usec = timeout_s > 0 ? (DWORD64)timeout_s * 1000000ULL : 0;
    DWORD64 start_va = entry_va;
    uc_err err = UC_ERR_OK;

    for (int round = 0; round < 1024; round++) {
        DWORD64 until = VMP_FAKE_STUB_RET;
        if (g_veh.phase == 1) {
            start_va = g_veh.handler;
            until = VMP_VEH_RET_MAGIC;
            g_veh.phase = 3;
        }
        err = uc_emu_start(uc, start_va, until, usec, 0);

        if (g_veh.phase == 3 && until == VMP_VEH_RET_MAGIC) {
            DWORD64 disp = 0;
            uc_reg_read(uc, UC_X86_REG_RAX, &disp);
            if ((int64_t)disp == -1) {
                DWORD64 resume = g_veh.fault_rip;
                emu_veh_restore(e, &resume);
                g_veh.phase = 0;
                start_va = resume;
                continue;
            }
            if (g_veh.h_idx > 0) {
                g_veh.h_idx--;
                g_veh.handler = g_veh_handlers[g_veh.h_idx];
                g_veh.phase = 1;
                continue;
            }
            snprintf(e->stats->stop_reason, sizeof(e->stats->stop_reason),
                     "veh passed on 0x%llX rip=%llX",
                     (unsigned long long)g_veh.fault_addr,
                     (unsigned long long)g_veh.fault_rip);
            break;
        }
        break;
    }

    e->stats->elapsed_ms = (DWORD64)((double)(clock() - t0) * 1000.0 / CLOCKS_PER_SEC);
    e->stats->veh_count = g_veh.count;

    if (err != UC_ERR_OK && !e->stats->stop_reason[0]) {
        DWORD64 rip = 0;
        uc_reg_read(uc, UC_X86_REG_RIP, &rip);
        snprintf(e->stats->stop_reason, sizeof(e->stats->stop_reason),
                 "uc error: %s @ rip=%llX", uc_strerror(err), (unsigned long long)rip);
    }
    if (!e->stats->stop_reason[0]) {
        DWORD64 rip = 0;
        uc_reg_read(uc, UC_X86_REG_RIP, &rip);
        if (rip == VMP_FAKE_STUB_RET)
            snprintf(e->stats->stop_reason, sizeof(e->stats->stop_reason),
                     "reached FAKE_STUB_RET");
        else
            snprintf(e->stats->stop_reason, sizeof(e->stats->stop_reason), "stopped");
    }
    return e->stats->stop_reason;
}

int vmp_emu_load_live(VmpEmulator *e, const char *dump_path, const char *sidecar_path)
{
    if (!e || !e->uc) return 0;
    uc_engine *uc = ((VmpUc *)e->uc)->uc;

    /* The snapshot memory is relocated for the ASLR base it was captured at:
       absolute pointers inside .#Y@/.n!J only make sense at that base, so the
       dump must be mapped there, not at the preferred file base. */
    DWORD64 live_base = 0;
    if (sidecar_path) {
        VmpSidecar sc;
        memset(&sc, 0, sizeof(sc));
        if (vmp_sidecar_load(&sc, sidecar_path) && sc.image_base)
            live_base = sc.image_base;
    }
    if (!live_base || live_base == e->img.image_base)
        live_base = e->img.image_base;

    printf("[*] live base: dump=%s sidecar_base=0x%llX emu_base=0x%llX\n",
           dump_path, (unsigned long long)(sidecar_path ? live_base : 0),
           (unsigned long long)e->img.image_base);
    if (live_base != e->img.image_base) {
        DWORD64 map_sz = (e->img.size_of_image + 0xFFFFFULL) & ~0xFFFFFULL;
        uc_err me = uc_mem_map(uc, live_base, (size_t)map_sz, UC_PROT_ALL);
        if (me != UC_ERR_OK) {
            DWORD64 probe = 0;
            if (uc_mem_read(uc, live_base, &probe, 1) != UC_ERR_OK) {
                snprintf(e->err, sizeof(e->err),
                         "cannot map live base 0x%llX: %s",
                         (unsigned long long)live_base, uc_strerror(me));
                return 0;
            }
        }
        e->img.image_base = live_base;
    }

    FILE *f = fopen(dump_path, "rb");
    if (!f) {
        snprintf(e->err, sizeof(e->err), "live dump not found: %s", dump_path);
        return 0;
    }
    fseek(f, 0, SEEK_END);
    long fsz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (fsz <= 0) { fclose(f); return 0; }

    DWORD64 to_write = ((DWORD64)fsz < e->img.size_of_image) ? (DWORD64)fsz
                                                             : e->img.size_of_image;
    BYTE *buf = (BYTE *)malloc(0x10000);
    if (!buf) { fclose(f); return 0; }
    DWORD64 done = 0;
    while (done < to_write) {
        size_t want = (size_t)(to_write - done);
        if (want > 0x10000) want = 0x10000;
        size_t n = fread(buf, 1, want, f);
        if (!n) break;
        uc_mem_write(uc, e->img.image_base + done, buf, n);
        done += n;
    }
    free(buf);
    fclose(f);

    e->live_mode = 1;
    strncpy(e->live_dump_path, dump_path, MAX_PATH - 1);
    if (sidecar_path) strncpy(e->live_sidecar_path, sidecar_path, MAX_PATH - 1);

    if (e->img.dd_iat_rva && e->img.dd_iat_size) {
        DWORD want = e->img.dd_iat_size;
        if (want > sizeof(e->live_iat)) want = sizeof(e->live_iat);
        if (uc_mem_read(uc, e->img.image_base + e->img.dd_iat_rva, e->live_iat, want) == UC_ERR_OK) {
            e->live_iat_size = want;
            int nz = 0;
            for (int i = 0; i < (int)want; i++)
                if (e->live_iat[i]) nz++;
            printf("[*] live IAT: %u bytes, %d nonzero\n", (unsigned)want, nz);
        }
    }

    BYTE tbl[VMP_HANDLER_TABLE_SCAN];
    if (uc_mem_read(uc, e->img.image_base + VMP_HANDLER_TABLE_RVA, tbl, sizeof(tbl)) == UC_ERR_OK) {
        int nz = 0;
        for (size_t i = 0; i < sizeof(tbl); i++)
            if (tbl[i]) nz++;
        printf("[*] live handler table @RVA 0x%X: %d nonzero of 0x%X, %s\n",
               VMP_HANDLER_TABLE_RVA, nz, (unsigned)sizeof(tbl),
               nz < 64 ? "wiped, VMP anti-forensic" : "alive");
    }
    return 1;
}

int vmp_emu_load_snapshot_bytes(VmpEmulator *e, const BYTE *image, DWORD64 size)
{
    if (!e || !e->uc || !image) return 0;
    DWORD64 to_write = (size < e->img.size_of_image) ? size : e->img.size_of_image;
    if (uc_mem_write(((VmpUc *)e->uc)->uc, e->img.image_base, image, (size_t)to_write) != UC_ERR_OK)
        return 0;
    e->live_mode = 1;
    return 1;
}

void vmp_emu_trace_push(VmpEmulator *e, DWORD64 addr, const BYTE *bytes, int len)
{
    if (e) emu_trace_insn(e, addr, bytes, len);
}

#else

void vmp_emu_env_reads_dump(void)
{
    (void)0;
}


int vmp_emu_available(void)
{
    return 0;
}

VmpEmulator *vmp_emu_create(const char *pe_path, DWORD64 max_steps)
{
    (void)pe_path;
    (void)max_steps;
    fprintf(stderr,
            "[-] vmpdevirt emulation requires libunicorn: install libunicorn-dev "
            "or build with -DVMP_UNICORN with unicorn/unicorn.h on the include path, "
            "then link with -lunicorn\n");
    return NULL;
}

const char *vmp_emu_error(const VmpEmulator *e)
{
    (void)e;
    return "libunicorn not available in this build";
}

void vmp_emu_destroy(VmpEmulator *e)
{
    if (!e) return;
    vmp_image_free(&e->img);
    free(e->stats);
    free(e);
}

int vmp_emu_read_mem(VmpEmulator *e, DWORD64 addr, void *buf, size_t n)
{
    (void)e; (void)addr; (void)buf; (void)n;
    return 0;
}

int vmp_emu_write_mem(VmpEmulator *e, DWORD64 addr, const void *buf, size_t n)
{
    (void)e; (void)addr; (void)buf; (void)n;
    return 0;
}

int vmp_emu_reg64(VmpEmulator *e, int idx, DWORD64 *out)
{
    (void)e; (void)idx; (void)out;
    return 0;
}

int vmp_emu_gs_base(VmpEmulator *e, DWORD64 *out)
{
    (void)e; (void)out;
    return 0;
}

int vmp_emu_regs(VmpEmulator *e, DWORD64 out[17])
{
    (void)e; (void)out;
    return 0;
}

int vmp_emu_set_regs(VmpEmulator *e, const DWORD64 in[17])
{
    (void)e; (void)in;
    return 0;
}

int vmp_emu_set_regs_intel(VmpEmulator *e, const DWORD64 in[16])
{
    (void)e; (void)in;
    return 0;
}

int vmp_emu_get_regs_intel(VmpEmulator *e, DWORD64 out[16])
{
    (void)e; (void)out;
    return 0;
}

int vmp_emu_ensure_mem(VmpEmulator *e, DWORD64 addr, size_t n)
{
    (void)e; (void)addr; (void)n;
    return 0;
}

const char *vmp_emu_reg_name(int idx)
{
    (void)idx;
    return "?";
}

int vmp_emu_run_tls(VmpEmulator *e, VmpTlsCb *out, int max)
{
    (void)e; (void)out; (void)max;
    return -1;
}

const char *vmp_emu_run(VmpEmulator *e, DWORD64 entry_va, int timeout_s)
{
    (void)e; (void)entry_va; (void)timeout_s;
    return "libunicorn not available";
}

int vmp_emu_load_live(VmpEmulator *e, const char *dump_path, const char *sidecar_path)
{
    (void)e; (void)dump_path; (void)sidecar_path;
    return 0;
}

int vmp_emu_load_snapshot_bytes(VmpEmulator *e, const BYTE *image, DWORD64 size)
{
    (void)e; (void)image; (void)size;
    return 0;
}

void vmp_emu_trace_push(VmpEmulator *e, DWORD64 addr, const BYTE *bytes, int len)
{
    (void)e; (void)addr; (void)bytes; (void)len;
}

#endif
