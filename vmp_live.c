#include "vmpdevirt.h"

static const char *g_live_tags[4] = {
    "t0_suspended", "t1_warm", "t2_text", "t3_final"
};

const char *vmp_live_tag(int idx)
{
    if (idx < 0 || idx > 3) return NULL;
    return g_live_tags[idx];
}

int vmp_live_tag_count(void)
{
    return 4;
}

const char *vmp_live_error(int code)
{
    switch (code) {
    case VMP_LIVE_OK: return "ok";
    case VMP_LIVE_ERR_OS:
        return "live capture requires Windows, this build runs on another OS";
    case VMP_LIVE_ERR_CREATE: return "CreateProcessW failed";
    case VMP_LIVE_ERR_OPEN: return "OpenProcess failed";
    case VMP_LIVE_ERR_IO: return "process memory read failed";
    case VMP_LIVE_ERR_NOMEM: return "out of memory";
    case VMP_LIVE_ERR_EXITED: return "process already exited";
    default: return "unknown error";
    }
}

static void sidecar_escape(FILE *f, const char *s)
{
    for (; *s; s++) {
        if (*s == '"') fprintf(f, "\\\"");
        else if (*s == '\\') fprintf(f, "\\\\");
        else if ((unsigned char)*s < 0x20) fprintf(f, "\\u%04X", (unsigned char)*s);
        else fputc(*s, f);
    }
}

static void sidecar_hex_str(FILE *f, const BYTE *p, int len)
{
    for (int i = 0; i < len; i++)
        fprintf(f, "%02X", p[i]);
}

int vmp_live_sidecar_write(const char *path, const char *tag, DWORD pid,
                           DWORD64 image_base, DWORD64 image_size,
                           const VmpSidecarModule *mods, int mod_count,
                           const BYTE *iat, int iat_len,
                           const BYTE *ht, int ht_len,
                           DWORD64 stack_base, DWORD64 stack_limit,
                           DWORD64 stack_size,
                           const DWORD64 *regs)
{
    FILE *f = fopen(path, "wb");
    if (!f) return 0;
    fprintf(f, "\xEF\xBB\xBF");
    fprintf(f, "{\n");
    fprintf(f, "    \"tag\":  \"%s\",\n", tag);
    fprintf(f, "    \"pid\":  %lu,\n", (unsigned long)pid);
    fprintf(f, "    \"image_base\":  \"0x%llX\",\n", (unsigned long long)image_base);
    fprintf(f, "    \"image_size\":  \"0x%llX\",\n", (unsigned long long)image_size);
    if (mod_count > 0) {
        fprintf(f, "    \"modules\":  [\n");
        for (int i = 0; i < mod_count; i++) {
            fprintf(f, "                   [\"%llX\", %llu, \"",
                    (unsigned long long)mods[i].base,
                    (unsigned long long)mods[i].size);
            sidecar_escape(f, mods[i].path);
            fprintf(f, "\"]%s\n", (i < mod_count - 1) ? "," : "");
        }
        fprintf(f, "               ],\n");
    } else {
        fprintf(f, "    \"modules\":  [],\n");
    }
    if (iat && iat_len > 0) {
        fprintf(f, "    \"iat_rva_0x1b92000_hex\":  \"");
        sidecar_hex_str(f, iat, iat_len);
        fprintf(f, "\",\n");
    } else {
        fprintf(f, "    \"iat_rva_0x1b92000_hex\":  null,\n");
    }
    if (ht && ht_len > 0) {
        fprintf(f, "    \"handler_table_rva_0x466d000_hex\":  \"");
        sidecar_hex_str(f, ht, ht_len);
        fprintf(f, "\",\n");
    } else {
        fprintf(f, "    \"handler_table_rva_0x466d000_hex\":  null,\n");
    }
    if (stack_size > 0) {
        fprintf(f, "    \"stack_base\":  \"0x%llX\",\n",
                (unsigned long long)stack_base);
        fprintf(f, "    \"stack_limit\":  \"0x%llX\",\n",
                (unsigned long long)stack_limit);
        fprintf(f, "    \"stack_size\":  \"0x%llX\",\n",
                (unsigned long long)stack_size);
    } else {
        fprintf(f, "    \"stack_base\":  null,\n");
        fprintf(f, "    \"stack_size\":  \"0x0\",\n");
    }
    if (regs) {
        fprintf(f, "    \"context_hex\":  \"");
        sidecar_hex_str(f, (const BYTE *)regs, 17 * 8);
        fprintf(f, "\"\n");
    } else {
        fprintf(f, "    \"context_hex\":  null\n");
    }
    fprintf(f, "}\n");
    fclose(f);
    return 1;
}

#ifdef _WIN32

typedef BOOL (WINAPI *pfnEnumProcessModulesEx)(HANDLE, HMODULE *, DWORD, LPDWORD, DWORD);
typedef BOOL (WINAPI *pfnGetModuleInformation)(HANDLE, HMODULE, LPVOID, DWORD);
typedef DWORD (WINAPI *pfnGetModuleFileNameExW)(HANDLE, HMODULE, LPWSTR, DWORD);

typedef struct {
    LPVOID lpBaseOfDll;
    DWORD  SizeOfImage;
    LPVOID EntryPoint;
} VMP_MODULEINFO;

typedef struct {
    pfnEnumProcessModulesEx enum_modules;
    pfnGetModuleInformation get_module_info;
    pfnGetModuleFileNameExW get_module_name;
} VmpPsApi;

typedef LONG NTSTATUS_;
typedef struct {
    NTSTATUS_ ExitStatus;
    LPVOID TebBaseAddress;
    LPVOID UniqueProcess;
    LPVOID UniqueThread;
    LPVOID AffinityMask;
    LONG Priority;
    LONG BasePriority;
} VMP_THREAD_BASIC_INFORMATION;

static int psapi_resolve(VmpPsApi *api)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    if (!k32) return 0;
    api->enum_modules = (pfnEnumProcessModulesEx)
        GetProcAddress(k32, "K32EnumProcessModulesEx");
    api->get_module_info = (pfnGetModuleInformation)
        GetProcAddress(k32, "K32GetModuleInformation");
    api->get_module_name = (pfnGetModuleFileNameExW)
        GetProcAddress(k32, "K32GetModuleFileNameExW");
    if (api->enum_modules && api->get_module_info && api->get_module_name)
        return 1;
    HMODULE ps = LoadLibraryA("psapi.dll");
    if (!ps) return 0;
    if (!api->enum_modules)
        api->enum_modules = (pfnEnumProcessModulesEx)GetProcAddress(ps, "EnumProcessModulesEx");
    if (!api->get_module_info)
        api->get_module_info = (pfnGetModuleInformation)GetProcAddress(ps, "GetModuleInformation");
    if (!api->get_module_name)
        api->get_module_name = (pfnGetModuleFileNameExW)GetProcAddress(ps, "GetModuleFileNameExW");
    return api->enum_modules && api->get_module_info && api->get_module_name;
}

typedef LONG (WINAPI *pfnNtQueryInformationProcess)(HANDLE, ULONG, PVOID, ULONG, PULONG);

typedef struct {
    LONG       ExitStatus;
    PVOID      PebBaseAddress;
    ULONG_PTR  AffinityMask;
    LONG       BasePriority;
    ULONG_PTR  UniqueProcessId;
    ULONG_PTR  InheritedFromUniqueProcessId;
} VMP_PROCESS_BASIC_INFORMATION;

static int live_peb(HANDLE hProc, VMP_PROCESS_BASIC_INFORMATION *pbi)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    if (!nt) return 0;
    pfnNtQueryInformationProcess qip = (pfnNtQueryInformationProcess)
        GetProcAddress(nt, "NtQueryInformationProcess");
    if (!qip) return 0;
    ULONG rl = 0;
    memset(pbi, 0, sizeof(*pbi));
    return qip(hProc, 0, pbi, sizeof(*pbi), &rl) == 0 && pbi->PebBaseAddress != NULL;
}

static int live_is_pe_image(HANDLE hProc, DWORD64 base)
{
    BYTE hdr[0x400];
    SIZE_T rd = 0;
    if (!base) return 0;
    if (!ReadProcessMemory(hProc, (LPCVOID)(DWORD_PTR)base, hdr, sizeof(hdr), &rd) || rd < 0x200)
        return 0;
    if (hdr[0] != 'M' || hdr[1] != 'Z') return 0;
    DWORD off = *(DWORD *)(hdr + 0x3C);
    if (off < 0x40 || off > 0x380) return 0;
    if (*(DWORD *)(hdr + off) != 0x00004550) return 0;
    return 1;
}

/* PEB.ImageBaseAddress is filled by the kernel when the process is created, so
   it is already valid for a CREATE_SUSPENDED process. The PSAPI module list is
   not: it is built by the loader on the first thread switch, which has not run
   yet, so EnumProcessModulesEx returns an empty or partial list there. */
static DWORD64 live_peb_image_base(HANDLE hProc)
{
    VMP_PROCESS_BASIC_INFORMATION pbi;
    if (!live_peb(hProc, &pbi)) return 0;
    BYTE peb[0x40];
    SIZE_T rd = 0;
    if (!ReadProcessMemory(hProc, pbi.PebBaseAddress, peb, sizeof(peb), &rd) || rd < 0x18)
        return 0;
    DWORD64 base = *(DWORD64 *)(peb + 0x10); /* PEB.ImageBaseAddress (x64) */
    return live_is_pe_image(hProc, base) ? base : 0;
}

/* WOW64 target: the 64-bit PEB does not describe the 32-bit image, the 32-bit
   PEB (ProcessWow64Information) does, with ImageBaseAddress at +0x08. */
static DWORD64 live_peb32_image_base(HANDLE hProc)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    if (!nt) return 0;
    pfnNtQueryInformationProcess qip = (pfnNtQueryInformationProcess)
        GetProcAddress(nt, "NtQueryInformationProcess");
    if (!qip) return 0;
    PVOID peb32 = NULL;
    ULONG rl = 0;
    if (qip(hProc, 26 /* ProcessWow64Information */, &peb32, sizeof(peb32), &rl) != 0)
        return 0;
    if (!peb32) return 0;
    BYTE peb[0x10];
    SIZE_T rd = 0;
    if (!ReadProcessMemory(hProc, peb32, peb, sizeof(peb), &rd) || rd < 0x0C)
        return 0;
    DWORD64 base = (DWORD64)*(DWORD *)(peb + 0x08);
    return live_is_pe_image(hProc, base) ? base : 0;
}

static DWORD64 live_scan_image_base(HANDLE hProc)
{
    DWORD64 cur = 0x10000;
    for (int i = 0; i < 8192 && cur < 0x7FFFFFFF0000ULL; i++) {
        MEMORY_BASIC_INFORMATION mbi;
        if (!VirtualQueryEx(hProc, (LPCVOID)(DWORD_PTR)cur, &mbi, sizeof(mbi))) break;
        DWORD64 b = (DWORD64)(DWORD_PTR)mbi.BaseAddress;
        DWORD64 rend = b + mbi.RegionSize;
        if (rend <= cur) break;
        if (mbi.State == MEM_COMMIT && mbi.Type == MEM_IMAGE &&
            (DWORD64)(DWORD_PTR)mbi.AllocationBase == b && live_is_pe_image(hProc, b))
            return b;
        cur = rend;
    }
    return 0;
}

static DWORD64 live_image_base(HANDLE hProc, VmpPsApi *api)
{
    for (int attempt = 0; attempt < 3; attempt++) {
        DWORD64 base = live_peb_image_base(hProc);
        if (base) return base;

        base = live_peb32_image_base(hProc);
        if (base) return base;

        if (api && api->enum_modules && api->get_module_info) {
            HMODULE mods[256];
            DWORD needed = 0;
            if (api->enum_modules(hProc, mods, sizeof(mods), &needed, 3) &&
                needed >= sizeof(HMODULE)) {
                int n = (int)(needed / sizeof(HMODULE));
                if (n > 256) n = 256;
                for (int i = 0; i < n; i++) {
                    VMP_MODULEINFO mi;
                    memset(&mi, 0, sizeof(mi));
                    if (!api->get_module_info(hProc, mods[i], &mi, sizeof(mi))) continue;
                    DWORD64 b = (DWORD64)(DWORD_PTR)mi.lpBaseOfDll;
                    if (live_is_pe_image(hProc, b)) return b;
                }
            }
        }

        base = live_scan_image_base(hProc);
        if (base) return base;
        Sleep(30);
    }
    return 0;
}

static DWORD live_image_size_vq(HANDLE hProc, DWORD64 base)
{
    DWORD64 cur = base, total = 0;
    for (int i = 0; i < 4096; i++) {
        MEMORY_BASIC_INFORMATION mbi;
        if (!VirtualQueryEx(hProc, (LPCVOID)(DWORD_PTR)cur, &mbi, sizeof(mbi))) break;
        if ((DWORD64)(DWORD_PTR)mbi.AllocationBase != base) break;
        DWORD64 rend = (DWORD64)(DWORD_PTR)mbi.BaseAddress + mbi.RegionSize;
        if (rend <= cur) break;
        total = rend - base;
        cur = rend;
    }
    return (DWORD)total;
}

static DWORD live_image_size(HANDLE hProc, DWORD64 base)
{
    BYTE hdr[0x400];
    SIZE_T rd = 0;
    if (ReadProcessMemory(hProc, (LPCVOID)(DWORD_PTR)base, hdr, sizeof(hdr), &rd) && rd >= 0x200) {
        DWORD pe_off = *(DWORD *)(hdr + 0x3C);
        if (pe_off >= 0x40 && pe_off <= 0x380 &&
            *(DWORD *)(hdr + pe_off) == 0x00004550) {
            DWORD sz = *(DWORD *)(hdr + pe_off + 24 + 56);
            if (sz) return sz;
        }
    }
    return live_image_size_vq(hProc, base);
}

static int live_snapshot(HANDLE hProc, DWORD64 base, DWORD size, BYTE *out)
{
    memset(out, 0, size);
    DWORD64 cur = base;
    DWORD64 end = base + size;
    while (cur < end) {
        MEMORY_BASIC_INFORMATION mbi;
        if (!VirtualQueryEx(hProc, (LPCVOID)(DWORD_PTR)cur, &mbi, sizeof(mbi))) break;
        DWORD64 region_end = (DWORD64)(DWORD_PTR)mbi.BaseAddress + mbi.RegionSize;
        if ((mbi.State & MEM_COMMIT) && region_end > base) {
            DWORD64 lo = cur > base ? cur : base;
            DWORD64 hi = region_end < end ? region_end : end;
            if (hi > lo) {
                SIZE_T rd = 0;
                ReadProcessMemory(hProc, (LPCVOID)(DWORD_PTR)lo,
                                  out + (size_t)(lo - base), (SIZE_T)(hi - lo), &rd);
            }
        }
        if (region_end <= cur) break;
        cur = region_end;
    }
    return 1;
}

static int live_read_range(HANDLE hProc, DWORD64 addr, int len, BYTE *out)
{
    SIZE_T rd = 0;
    if (!ReadProcessMemory(hProc, (LPCVOID)(DWORD_PTR)addr, out, len, &rd)) return 0;
    return (int)rd == len;
}

static int live_modules_ldr(HANDLE hProc, VmpSidecarModule *mods, int max)
{
    VMP_PROCESS_BASIC_INFORMATION pbi;
    if (!live_peb(hProc, &pbi)) return 0;
    BYTE peb[0x40];
    SIZE_T rd = 0;
    if (!ReadProcessMemory(hProc, pbi.PebBaseAddress, peb, sizeof(peb), &rd) || rd < 0x20)
        return 0;
    DWORD64 ldr = *(DWORD64 *)(peb + 0x18); /* PEB.Ldr */
    if (!ldr) return 0;
    BYTE lh[0x30];
    if (!ReadProcessMemory(hProc, (LPCVOID)(DWORD_PTR)ldr, lh, sizeof(lh), &rd) || rd < 0x28)
        return 0;
    DWORD64 head = ldr + 0x10; /* PEB_LDR_DATA.InLoadOrderModuleList */
    DWORD64 flink = *(DWORD64 *)(lh + 0x10);
    int count = 0, guard = 0;
    while (flink && flink != head && guard++ < 512 && count < max) {
        BYTE e[0x70];
        if (!ReadProcessMemory(hProc, (LPCVOID)(DWORD_PTR)flink, e, sizeof(e), &rd) || rd < 0x60)
            break;
        DWORD64 dll = *(DWORD64 *)(e + 0x30); /* DllBase */
        DWORD sz = *(DWORD *)(e + 0x40);      /* SizeOfImage */
        USHORT nlen = *(USHORT *)(e + 0x48);  /* FullDllName.Length */
        DWORD64 nb = *(DWORD64 *)(e + 0x50);  /* FullDllName.Buffer */
        if (dll && sz) {
            VmpSidecarModule *m = &mods[count];
            m->base = dll;
            m->size = sz;
            m->path[0] = '\0';
            int p = 0;
            if (nb && nlen) {
                WCHAR wname[512];
                int wn = (int)(nlen / sizeof(WCHAR));
                if (wn > 511) wn = 511;
                if (ReadProcessMemory(hProc, (LPCVOID)(DWORD_PTR)nb, wname,
                                      (SIZE_T)(wn * sizeof(WCHAR)), &rd)) {
                    for (; p < wn && p < MAX_PATH - 1 && wname[p]; p++)
                        m->path[p] = (char)wname[p];
                }
            }
            m->path[p] = '\0';
            count++;
        }
        flink = *(DWORD64 *)(e + 0x00); /* InLoadOrderLinks.Flink */
    }
    return count;
}

static void live_process_image_path(HANDLE hProc, char *out, int cap)
{
    WCHAR w[512];
    DWORD n = 512;
    out[0] = '\0';
    if (!QueryFullProcessImageNameW(hProc, 0, w, &n)) return;
    int i = 0;
    for (; i < (int)n && i < cap - 1; i++)
        out[i] = (char)w[i];
    out[i] = '\0';
}

static int live_modules(HANDLE hProc, DWORD pid, VmpPsApi *api,
                        VmpSidecarModule *mods, int max)
{
    HANDLE h = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
    int count = 0;
    if (h) {
        HMODULE hmods[256];
        DWORD needed = 0;
        if (api->enum_modules(h, hmods, sizeof(hmods), &needed, 3)) {
            int n = (int)(needed / sizeof(HMODULE));
            if (n > 256) n = 256;
            for (int i = 0; i < n && count < max; i++) {
                VMP_MODULEINFO mi;
                memset(&mi, 0, sizeof(mi));
                if (!api->get_module_info(h, hmods[i], &mi, sizeof(mi))) continue;
                WCHAR wpath[512];
                wpath[0] = L'\0';
                api->get_module_name(h, hmods[i], wpath, 512);
                VmpSidecarModule *m = &mods[count];
                m->base = (DWORD64)(DWORD_PTR)mi.lpBaseOfDll;
                m->size = mi.SizeOfImage;
                int p = 0;
                for (; p < MAX_PATH - 1 && wpath[p]; p++)
                    m->path[p] = (char)wpath[p];
                m->path[p] = '\0';
                count++;
            }
        }
        CloseHandle(h);
    }
    if (count > 0) return count;
    return live_modules_ldr(hProc, mods, max);
}

static int live_save_snapshot(HANDLE hProc, HANDLE hThread, DWORD pid, VmpPsApi *api,
                              const char *out_dir, const char *tag, int thread_running)
{
    if (thread_running && SuspendThread(hThread) == (DWORD)-1)
        thread_running = 0;

    DWORD exit_code = 0;
    if (GetExitCodeProcess(hProc, &exit_code) && exit_code != STILL_ACTIVE) {
        printf("[*] live %s: process exited with code %lu, snapshot skipped\n",
               tag, (unsigned long)exit_code);
        return VMP_LIVE_ERR_EXITED;
    }

    DWORD64 live_regs[17];
    int have_regs = 0;
    CONTEXT ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.ContextFlags = CONTEXT_FULL;
    if (GetThreadContext(hThread, &ctx)) {
        live_regs[0] = ctx.Rax;  live_regs[1] = ctx.Rbx;
        live_regs[2] = ctx.Rcx;  live_regs[3] = ctx.Rdx;
        live_regs[4] = ctx.Rsi;  live_regs[5] = ctx.Rdi;
        live_regs[6] = ctx.Rbp;  live_regs[7] = ctx.Rsp;
        live_regs[8] = ctx.R8;   live_regs[9] = ctx.R9;
        live_regs[10] = ctx.R10; live_regs[11] = ctx.R11;
        live_regs[12] = ctx.R12; live_regs[13] = ctx.R13;
        live_regs[14] = ctx.R14; live_regs[15] = ctx.R15;
        live_regs[16] = ctx.Rip;
        have_regs = 1;
    } else {
        printf("[!] live %s: GetThreadContext failed, error %lu\n",
               tag, (unsigned long)GetLastError());
    }

    DWORD64 base = live_image_base(hProc, api);
    if (!base) {
        printf("[!] live %s: image base not found (last error %lu)\n",
               tag, (unsigned long)GetLastError());
        return VMP_LIVE_ERR_IO;
    }
    DWORD size = live_image_size(hProc, base);
    if (!size) {
        printf("[!] live: image size not readable\n");
        return VMP_LIVE_ERR_IO;
    }
    printf("[*] live %s: base=0x%llX size=0x%X\n",
           tag, (unsigned long long)base, size);

    BYTE *img = (BYTE *)malloc(size);
    if (!img) return VMP_LIVE_ERR_NOMEM;
    live_snapshot(hProc, base, size, img);

    char bin_path[MAX_PATH];
    char json_path[MAX_PATH];
    snprintf(bin_path, sizeof(bin_path), "%s\\dump_%s.bin", out_dir, tag);
    snprintf(json_path, sizeof(json_path), "%s\\dump_%s.sidecar.json", out_dir, tag);
    FILE *f = fopen(bin_path, "wb");
    if (!f) { free(img); return VMP_LIVE_ERR_IO; }
    fwrite(img, 1, size, f);
    fclose(f);
    free(img);

    VmpSidecarModule mods[VMP_MAX_MODULES];
    int mod_count = live_modules(hProc, pid, api, mods, VMP_MAX_MODULES);

    /* The loader list is empty for a just-created suspended process, so the main
       image can be the only module we know. Keep it in the sidecar regardless. */
    int have_main = 0;
    for (int i = 0; i < mod_count; i++)
        if (mods[i].base == base) { have_main = 1; break; }
    if (!have_main && mod_count < VMP_MAX_MODULES) {
        VmpSidecarModule *m = &mods[mod_count++];
        m->base = base;
        m->size = size;
        live_process_image_path(hProc, m->path, MAX_PATH);
    }

    BYTE iat[0x58];
    BYTE ht[VMP_HANDLER_TABLE_SCAN];
    int have_iat = live_read_range(hProc, base + VMP_IAT_RVA_DEFAULT,
                                   VMP_IAT_SIZE_DEFAULT, iat);
    int have_ht = live_read_range(hProc, base + VMP_HANDLER_TABLE_RVA,
                                  VMP_HANDLER_TABLE_SCAN, ht);

    DWORD64 stack_base = 0, stack_limit = 0, stack_size = 0;
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    if (ntdll) {
        LONG (WINAPI *pNtQIT)(HANDLE, ULONG, PVOID, ULONG, PULONG) =
            (LONG (WINAPI *)(HANDLE, ULONG, PVOID, ULONG, PULONG))
                GetProcAddress(ntdll, "NtQueryInformationThread");
        if (pNtQIT) {
            VMP_THREAD_BASIC_INFORMATION tbi;
            memset(&tbi, 0, sizeof(tbi));
            if (pNtQIT(hThread, 0, &tbi, sizeof(tbi), NULL) == 0 && tbi.TebBaseAddress) {
                BYTE teb[0x40];
                SIZE_T rd = 0;
                if (ReadProcessMemory(hProc, tbi.TebBaseAddress, teb, sizeof(teb), &rd) &&
                    rd >= 0x18) {
                    stack_base = *(DWORD64 *)(teb + 0x08);
                    stack_limit = *(DWORD64 *)(teb + 0x10);
                    if (stack_base > stack_limit && stack_base - stack_limit < 0x400000) {
                        stack_size = stack_base - stack_limit;
                        BYTE *stack = (BYTE *)malloc((size_t)stack_size);
                        if (stack) {
                            memset(stack, 0, (size_t)stack_size);
                            live_snapshot(hProc, stack_limit, (DWORD)stack_size, stack);
                            char stack_path[MAX_PATH];
                            snprintf(stack_path, sizeof(stack_path),
                                     "%s\\stack_%s.bin", out_dir, tag);
                            FILE *sf = fopen(stack_path, "wb");
                            if (sf) {
                                fwrite(stack, 1, (size_t)stack_size, sf);
                                fclose(sf);
                                printf("[+] live %s: stack 0x%llX..0x%llX -> %s\n",
                                       tag, (unsigned long long)stack_limit,
                                       (unsigned long long)stack_base, stack_path);
                            }
                            free(stack);
                        }
                    }
                }
            }
        }
    }

    vmp_live_sidecar_write(json_path, tag, pid, base, size,
                           mods, mod_count,
                           have_iat ? iat : NULL, have_iat ? VMP_IAT_SIZE_DEFAULT : 0,
                           have_ht ? ht : NULL, have_ht ? VMP_HANDLER_TABLE_SCAN : 0,
                           stack_base, stack_limit, stack_size,
                           have_regs ? live_regs : NULL);
    if (have_regs)
        printf("[+] live %s: rip=0x%llX rsp=0x%llX\n", tag,
               (unsigned long long)live_regs[16],
               (unsigned long long)live_regs[7]);
    if (thread_running)
        ResumeThread(hThread);
    printf("[+] live %s: %s + %s, modules=%d\n", tag, bin_path, json_path, mod_count);
    return VMP_LIVE_OK;
}

int vmp_live_capture(const char *exe_path, const char *out_dir,
                     int warmup_ms, int decrypt_timeout_ms,
                     int settle_ms, int poll_ms, int keep_running)
{
    VmpPsApi api;
    memset(&api, 0, sizeof(api));
    if (!psapi_resolve(&api)) {
        printf("[-] live: psapi helpers unavailable\n");
        return VMP_LIVE_ERR_OPEN;
    }

    printf("[*] live: %s\n", exe_path);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));

    WCHAR wexe[MAX_PATH * 2];
    int n = 0;
    for (; exe_path[n] && n < MAX_PATH * 2 - 1; n++)
        wexe[n] = (WCHAR)(unsigned char)exe_path[n];
    wexe[n] = L'\0';

    if (!CreateProcessW(wexe, NULL, NULL, NULL, FALSE, CREATE_SUSPENDED,
                        NULL, NULL, &si, &pi)) {
        printf("[-] live: CreateProcessW failed, error %lu\n",
               (unsigned long)GetLastError());
        return VMP_LIVE_ERR_CREATE;
    }
    printf("[*] live: pid=%lu suspended\n", (unsigned long)pi.dwProcessId);

    HANDLE hProc = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION,
                               FALSE, pi.dwProcessId);
    if (!hProc) {
        TerminateProcess(pi.hProcess, 0);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return VMP_LIVE_ERR_OPEN;
    }

    int rc = live_save_snapshot(hProc, pi.hThread, pi.dwProcessId, &api, out_dir,
                                vmp_live_tag(0), 0);
    if (rc != VMP_LIVE_OK) {
        printf("[*] live: t0 snapshot unavailable (%s), retrying after resume\n",
               vmp_live_error(rc));
        rc = VMP_LIVE_OK;
    }

    ResumeThread(pi.hThread);
    Sleep(warmup_ms);

    rc = live_save_snapshot(hProc, pi.hThread, pi.dwProcessId, &api, out_dir,
                            vmp_live_tag(1), 1);
    if (rc == VMP_LIVE_ERR_EXITED) { rc = VMP_LIVE_OK; goto done; }
    if (rc != VMP_LIVE_OK) goto done;

    int decrypted = 0;
    DWORD t0 = GetTickCount();
    while (GetTickCount() - t0 < (DWORD)decrypt_timeout_ms) {
        DWORD ec;
        if (GetExitCodeProcess(pi.hProcess, &ec) && ec != STILL_ACTIVE) {
            printf("[!] live: process exited before decryption\n");
            break;
        }
        BYTE page[0x1000];
        DWORD64 base = live_image_base(hProc, &api);
        if (base && live_read_range(hProc, base + VMP_TEXT_RVA_DEFAULT, 0x1000, page)) {
            int nz = 0;
            for (int i = 0; i < 0x1000; i++)
                if (page[i]) nz++;
            if (nz > 512) {
                decrypted = 1;
                printf("[*] live: .text decrypted, %d nonzero of 4096\n", nz);
                break;
            }
        }
        Sleep(poll_ms);
    }
    if (!decrypted)
        printf("[!] live: .text decrypt timeout, snapshot taken as is\n");

    rc = live_save_snapshot(hProc, pi.hThread, pi.dwProcessId, &api, out_dir,
                            vmp_live_tag(2), 1);
    if (rc == VMP_LIVE_ERR_EXITED) { rc = VMP_LIVE_OK; goto done; }
    if (rc != VMP_LIVE_OK) goto done;

    Sleep(settle_ms);
    rc = live_save_snapshot(hProc, pi.hThread, pi.dwProcessId, &api, out_dir,
                            vmp_live_tag(3), 1);
    if (rc == VMP_LIVE_ERR_EXITED) rc = VMP_LIVE_OK;

done:
    if (!keep_running) {
        TerminateProcess(pi.hProcess, 0);
        printf("[*] live: process terminated, -keep-running keeps it alive\n");
    }
    CloseHandle(hProc);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return rc;
}

#else

int vmp_live_capture(const char *exe_path, const char *out_dir,
                     int warmup_ms, int decrypt_timeout_ms,
                     int settle_ms, int poll_ms, int keep_running)
{
    (void)exe_path;
    (void)out_dir;
    (void)warmup_ms;
    (void)decrypt_timeout_ms;
    (void)settle_ms;
    (void)poll_ms;
    (void)keep_running;
    printf("[-] live: %s\n", vmp_live_error(VMP_LIVE_ERR_OS));
    return VMP_LIVE_ERR_OS;
}

#endif
