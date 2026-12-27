#include "vmpdevirt.h"

static const char *g_default_apis[][2] = {
    {"kernel32.dll", "AddVectoredExceptionHandler"},
    {"kernel32.dll", "RemoveVectoredExceptionHandler"},
    {"user32.dll", "CreateWindowExW"},
    {"gdi32.dll", "CreateFontW"},
    {"comctl32.dll", "InitCommonControlsEx"},
    {"msvcrt.dll", "___lc_codepage_func"},
    {"kernel32.dll", "LoadLibraryA"},
    {"kernel32.dll", "LoadLibraryW"},
    {"kernel32.dll", "GetProcAddress"},
    {"kernel32.dll", "VirtualAlloc"},
    {"kernel32.dll", "VirtualProtect"},
    {"kernel32.dll", "VirtualFree"},
    {"kernel32.dll", "GetModuleHandleA"},
    {"kernel32.dll", "GetModuleHandleW"},
    {"kernel32.dll", "CreateFileW"},
    {"kernel32.dll", "ReadFile"},
    {"kernel32.dll", "WriteFile"},
    {"kernel32.dll", "CloseHandle"},
    {"kernel32.dll", "GetSystemTimeAsFileTime"},
    {"kernel32.dll", "QueryPerformanceCounter"},
    {"kernel32.dll", "GetTickCount"},
    {"kernel32.dll", "GetTickCount64"},
    {"kernel32.dll", "ExitProcess"},
    {"kernel32.dll", "TerminateProcess"},
    {"kernel32.dll", "GetCurrentProcess"},
    {"kernel32.dll", "GetCurrentThreadId"},
    {"kernel32.dll", "GetStartupInfoW"},
    {"kernel32.dll", "GetCommandLineW"},
    {"kernel32.dll", "GetEnvironmentVariableW"},
    {"kernel32.dll", "HeapAlloc"},
    {"kernel32.dll", "HeapFree"},
    {"kernel32.dll", "GetLastError"},
    {"kernel32.dll", "SetLastError"},
    {"kernel32.dll", "InitializeCriticalSection"},
    {"kernel32.dll", "EnterCriticalSection"},
    {"kernel32.dll", "LeaveCriticalSection"},
    {"kernel32.dll", "DeleteCriticalSection"},
    {"kernel32.dll", "GetModuleFileNameW"},
    {"kernel32.dll", "IsDebuggerPresent"},
    {"kernel32.dll", "CheckRemoteDebuggerPresent"},
    {"kernel32.dll", "OutputDebugStringA"},
    {"kernel32.dll", "GetVersionExW"},
    {"kernel32.dll", "RtlAddFunctionTable"},
    {"kernel32.dll", "RtlCaptureContext"},
    {"ntdll.dll", "RtlAllocateHeap"},
    {"ntdll.dll", "RtlFreeHeap"},
    {"ntdll.dll", "NtQueryInformationProcess"},
    {"ntdll.dll", "NtSetInformationThread"},
    {"ntdll.dll", "NtQuerySystemInformation"},
    {"ntdll.dll", "NtProtectVirtualMemory"},
    {"ntdll.dll", "NtAllocateVirtualMemory"},
    {"ntdll.dll", "NtQueryPerformanceCounter"},
    {"ntdll.dll", "NtDelayExecution"},
    {"ntdll.dll", "NtTerminateProcess"},
    {"ntdll.dll", "NtClose"},
    {"ntdll.dll", "RtlExitUserThread"},
    {"ntdll.dll", "LdrLoadDll"},
    {"ntdll.dll", "LdrGetProcedureAddress"},
};

#define VMP_API_SCRATCH       0x52000000ULL
#define VMP_MOD_MAX 64

typedef struct { char name[64]; DWORD64 base; } VmpModEntry;
static VmpModEntry g_mods[VMP_MOD_MAX];
static int g_mods_n = 0;
static DWORD64 g_scratch_next = VMP_API_SCRATCH;
static DWORD64 g_dynmod_next = 0x7FF820000000ULL;

void vmp_mod_reset(void)
{
    g_mods_n = 0;
    g_scratch_next = VMP_API_SCRATCH;
    g_dynmod_next = 0x7FF820000000ULL;
}

void vmp_mod_add(const char *name, DWORD64 base)
{
    if (g_mods_n >= VMP_MOD_MAX) return;
    snprintf(g_mods[g_mods_n].name, sizeof(g_mods[0].name), "%s", name);
    for (char *p = g_mods[g_mods_n].name; *p; p++)
        if (*p >= 'A' && *p <= 'Z') *p += 32;
    g_mods[g_mods_n].base = base;
    g_mods_n++;
}

const char *vmp_mod_name(DWORD64 base)
{
    for (int i = 0; i < g_mods_n; i++)
        if (g_mods[i].base == base) return g_mods[i].name;
    if (base == VMP_FAKE_NTDLL_BASE) return "ntdll.dll";
    if (base == VMP_FAKE_K32_BASE) return "kernel32.dll";
    return NULL;
}

DWORD64 vmp_mod_base(const char *name)
{
    for (int i = 0; i < g_mods_n; i++)
        if (_stricmp_null_safe(g_mods[i].name, name) == 0)
            return g_mods[i].base;
    return 0;
}

DWORD64 vmp_mod_next_base(void)
{
    DWORD64 b = g_dynmod_next;
    g_dynmod_next += 0x100000ULL;
    return b;
}

DWORD64 vmp_api_stub_scratch(void)
{
    DWORD64 a = g_scratch_next;
    g_scratch_next += VMP_FAKE_API_STEP;
    return a;
}

static int is_ntdll(const char *dll)
{
    return _stricmp_null_safe(dll, "ntdll.dll") == 0;
}

static int is_kernel32(const char *dll)
{
    return _stricmp_null_safe(dll, "kernel32.dll") == 0;
}

static DWORD64 api_stub_for(const char *dll, int index)
{
    if (is_ntdll(dll)) return VMP_FAKE_NTDLL_BASE + 0x10000 + (DWORD64)index * 0x10;
    if (is_kernel32(dll)) return VMP_FAKE_K32_BASE + 0x10000 + (DWORD64)index * 0x10;
    return VMP_API_SCRATCH + (DWORD64)index * VMP_FAKE_API_STEP;
}

int vmp_api_init(VmpApiCatalog *c)
{
    memset(c, 0, sizeof(*c));
    int n_nt = 0, n_k32 = 0;
    for (size_t i = 0; i < sizeof(g_default_apis) / sizeof(g_default_apis[0]); i++) {
        if (c->count >= VMP_MAX_IMPORTS) break;
        VmpApiEntry *e = &c->e[c->count];
        strncpy(e->dll, g_default_apis[i][0], sizeof(e->dll) - 1);
        strncpy(e->func, g_default_apis[i][1], sizeof(e->func) - 1);
        int idx = is_ntdll(e->dll) ? n_nt++ : is_kernel32(e->dll) ? n_k32++ : c->count;
        e->addr = api_stub_for(e->dll, idx);
        c->count++;
    }
    return c->count;
}

DWORD64 vmp_api_add(VmpApiCatalog *c, const char *dll, const char *func)
{
    if (c->count >= VMP_MAX_IMPORTS) return 0;
    VmpApiEntry *e = &c->e[c->count];
    strncpy(e->dll, dll, sizeof(e->dll) - 1);
    e->dll[sizeof(e->dll) - 1] = '\0';
    strncpy(e->func, func, sizeof(e->func) - 1);
    e->func[sizeof(e->func) - 1] = '\0';
    int idx = 0;
    if (is_ntdll(dll)) {
        for (int i = 0; i < c->count; i++)
            if (is_ntdll(c->e[i].dll)) idx++;
    } else if (is_kernel32(dll)) {
        for (int i = 0; i < c->count; i++)
            if (is_kernel32(c->e[i].dll)) idx++;
    } else {
        idx = c->count;
    }
    e->addr = is_ntdll(dll) || is_kernel32(dll)
                  ? api_stub_for(dll, idx)
                  : vmp_api_stub_scratch();
    c->count++;
    return e->addr;
}

DWORD64 vmp_api_resolve(VmpApiCatalog *c, const char *dll, const char *func)
{
    for (int i = 0; i < c->count; i++)
        if (_stricmp_null_safe(c->e[i].dll, dll) == 0 &&
            _stricmp_null_safe(c->e[i].func, func) == 0)
            return c->e[i].addr;
    return 0;
}

VmpApiEntry *vmp_api_by_addr(VmpApiCatalog *c, DWORD64 addr)
{
    for (int i = 0; i < c->count; i++)
        if (c->e[i].addr == addr) return &c->e[i];
    return NULL;
}

int vmp_api_ret_value(const char *func)
{
    if (strcmp(func, "IsDebuggerPresent") == 0) return 0;
    if (strcmp(func, "CheckRemoteDebuggerPresent") == 0) return 1;
    if (strcmp(func, "NtQueryInformationProcess") == 0) return (int)0xC0000003;
    return 1;
}

int vmp_api_is_exit(const char *func)
{
    return strcmp(func, "ExitProcess") == 0 ||
           strcmp(func, "TerminateProcess") == 0 ||
           strcmp(func, "NtTerminateProcess") == 0;
}
