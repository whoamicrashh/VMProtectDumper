#ifndef VMPDEVIRT_H
#define VMPDEVIRT_H

#include "vmpd.h"

#if defined(VMP_UNICORN)
#elif defined(__has_include)
#if __has_include(<unicorn/unicorn.h>)
#define VMP_UNICORN 1
#endif
#endif

#define VMP_FAKE_HEAP        0x70000000ULL
#define VMP_FAKE_HEAP_SIZE   0x10000000ULL
#define VMP_FAKE_STACK       0x60000000ULL
#define VMP_FAKE_STACK_SIZE  0x1000000ULL
#define VMP_FAKE_TEB         0x00007FF6C0000000ULL
#define VMP_FAKE_PEB         0x00007FF6C0001000ULL
#define VMP_FAKE_LDR         0x00007FF6C0002000ULL
#define VMP_FAKE_NTDLL       0x51000000ULL
#define VMP_FAKE_NTDLL_BASE 0x7FF800000000ULL
#define VMP_FAKE_K32_BASE   0x7FF810000000ULL
#define VMP_FAKE_API_STEP    0x100ULL
#define VMP_FAKE_STUB_RET    (VMP_FAKE_STACK - 0x1000ULL)
#define VMP_TIB_SIZE         0x2000

#define VMP_TEXT_RVA_DEFAULT        0x1000
#define VMP_IAT_RVA_DEFAULT         0x1b92000
#define VMP_IAT_SIZE_DEFAULT        0x58
#define VMP_HANDLER_TABLE_RVA       0x466d000
#define VMP_HANDLER_TABLE_SCAN      0x1000

#define VMP_MAX_MODULES    256
#define VMP_MAX_IMPORTS    512
#define VMP_TRACE_CAP      65536
#define VMP_API_CALL_CAP   4096
#define VMP_MAX_SECTIONS  MAX_SECTIONS

#ifdef _WIN32
#define VMP_PATH_FMT "%s\\"
#else
#define VMP_PATH_FMT "%s/"
#endif

typedef enum {
    VJ_NULL, VJ_BOOL, VJ_NUM, VJ_STR, VJ_ARR, VJ_OBJ
} VjType;

typedef struct VjNode {
    VjType type;
    char *key;
    void *arena;
    struct VjNode *child;
    struct VjNode *next;
    double num;
    char *str;
} VjNode;

VjNode *vj_parse_file(const char *path);
void vj_free(VjNode *n);
void vj_escape(FILE *f, const char *s);
VjNode *vj_get(VjNode *obj, const char *key);
VjNode *vj_index(VjNode *arr, int idx);
int vj_len(VjNode *arr);
const char *vj_str(VjNode *n);
double vj_num(VjNode *n);

typedef struct {
    char     name[16];
    DWORD    rva;
    DWORD    vsize;
    DWORD    raw_size;
    DWORD    characteristics;
    DWORD    raw_ptr;
} VmpSection;

typedef struct {
    BYTE    *data;
    size_t   size;
    DWORD64  image_base;
    DWORD    size_of_image;
    WORD     machine;
    DWORD    entry_rva;
    DWORD    size_of_headers;
    DWORD    dd_import_rva, dd_import_size;
    DWORD    dd_iat_rva, dd_iat_size;
    DWORD    dd_tls_rva, dd_tls_size;
    VmpSection secs[MAX_SECTIONS];
    int      sec_count;
} VmpImage;

typedef struct {
    DWORD slot_rva;
    char  dll[64];
    char  func[256];
    WORD  hint;
    int   by_ordinal;
} VmpImportSlot;

int  vmp_image_load(VmpImage *img, const char *path);
void vmp_image_free(VmpImage *img);
int  vmp_image_rva_to_off(const VmpImage *img, DWORD rva, DWORD *off);
int  vmp_image_imports(VmpImage *img, VmpImportSlot *out, int max);

typedef struct {
    char     dll[64];
    char     func[256];
    DWORD64  addr;
} VmpApiEntry;

typedef struct {
    VmpApiEntry e[VMP_MAX_IMPORTS];
    int count;
} VmpApiCatalog;

int vmp_api_init(VmpApiCatalog *c);
DWORD64 vmp_api_add(VmpApiCatalog *c, const char *dll, const char *func);
DWORD64 vmp_api_resolve(VmpApiCatalog *c, const char *dll, const char *func);
VmpApiEntry *vmp_api_by_addr(VmpApiCatalog *c, DWORD64 addr);
int vmp_api_ret_value(const char *func);
int vmp_api_is_exit(const char *func);

void vmp_mod_reset(void);
void vmp_mod_add(const char *name, DWORD64 base);
const char *vmp_mod_name(DWORD64 base);
DWORD64 vmp_mod_base(const char *name);
DWORD64 vmp_mod_next_base(void);
DWORD64 vmp_api_stub_scratch(void);


typedef struct {
    char     api[320];
    DWORD64  args[4];
} VmpApiCall;

typedef struct {
    DWORD64 addr;
    BYTE    len;
    BYTE    bytes[15];
} VmpTraceInsn;

typedef struct {
    DWORD64     insns;
    DWORD64     exceptions;
    DWORD64     elapsed_ms;
    VmpApiCall  api_calls[VMP_API_CALL_CAP];
    int         api_count;
    VmpTraceInsn trace[VMP_TRACE_CAP];
    int         trace_count;
    int         trace_pos;
    int         veh_count;
    char        stop_reason[96];
} VmpStats;

typedef struct {
    DWORD64 rva;
    int     ok;
    char    err[64];
} VmpTlsCb;

typedef struct VmpEmulator {
    VmpImage       img;
    VmpApiCatalog  api;
    VmpStats      *stats;
    void          *uc;
    DWORD64        max_steps;
    int            live_mode;
    BYTE           live_iat[0x400];
    DWORD          live_iat_size;
    char           live_dump_path[MAX_PATH];
    char           live_sidecar_path[MAX_PATH];
    char           err[160];
    int            orig_entry_rva;
    DWORD64        orig_code_entry;
    int            orig_code_entry_valid;
} VmpEmulator;

VmpEmulator *vmp_emu_create(const char *pe_path, DWORD64 max_steps);
void vmp_emu_destroy(VmpEmulator *e);
const char *vmp_emu_error(const VmpEmulator *e);


void *vmp_emu_uc_handle(VmpEmulator *e);
int  vmp_emu_available(void);
const char *vmp_emu_reg_name(int idx);
int  vmp_emu_read_mem(VmpEmulator *e, DWORD64 addr, void *buf, size_t n);
int  vmp_emu_write_mem(VmpEmulator *e, DWORD64 addr, const void *buf, size_t n);
int  vmp_emu_reg64(VmpEmulator *e, int idx, DWORD64 *out);
int  vmp_emu_gs_base(VmpEmulator *e, DWORD64 *out);
int  vmp_emu_run_tls(VmpEmulator *e, VmpTlsCb *out, int max);
const char *vmp_emu_run(VmpEmulator *e, DWORD64 entry_va, int timeout_s);
const char *vmp_emu_run_ctx(VmpEmulator *e, DWORD64 entry_va, int timeout_s);
const char *vmp_emu_run_args(VmpEmulator *e, DWORD64 entry_va, int timeout_s, DWORD64 rcx, DWORD64 rdx, DWORD64 r8, DWORD64 r9, DWORD64 eflags);
int  vmp_emu_load_live(VmpEmulator *e, const char *dump_path, const char *sidecar_path);
int  vmp_emu_load_snapshot_bytes(VmpEmulator *e, const BYTE *image, DWORD64 size);
int  vmp_emu_regs(VmpEmulator *e, DWORD64 out[17]);
int  vmp_emu_set_regs(VmpEmulator *e, const DWORD64 in[17]);

int  vmp_emu_set_regs_intel(VmpEmulator *e, const DWORD64 in[16]);
int  vmp_emu_get_regs_intel(VmpEmulator *e, DWORD64 out[16]);
int  vmp_emu_ensure_mem(VmpEmulator *e, DWORD64 addr, size_t n);
void vmp_emu_trace_push(VmpEmulator *e, DWORD64 addr, const BYTE *bytes, int len);
extern int g_vmp_env_read_log;
void vmp_emu_env_reads_dump(void);

typedef struct {
    char     name[16];
    DWORD64  va;
    DWORD    vsize;
    double   entropy;
} VmpSectionInfo;

typedef struct {
    int    found;
    DWORD  rva;
    int    total_dwords;
    int    nonzero;
    int    unique;
    int    in_nj;
    int    low_text;
    int    in_y;
    DWORD  samples[10];
    int    sample_count;
    char   table_sec[16];
    char   buffer_sec[16];
    DWORD  buffer_sec_rva;
    char   error[64];
} VmpHandlerTable;

typedef struct {
    VmpSectionInfo   vmp_secs[MAX_SECTIONS];
    int              vmp_sec_count;
    VmpHandlerTable  table;
    char             protection_arch[512];
} VmpAnalysis;

double vmp_entropy(const BYTE *p, size_t n);
int vmp_analyze(const VmpImage *img, VmpAnalysis *out);

int vmp_lift_run(const char *report_path, const char *out_dir);

typedef struct {
    DWORD64 base;
    DWORD64 size;
    char    path[MAX_PATH];
} VmpSidecarModule;

typedef struct {
    char             tag[32];
    DWORD            pid;
    DWORD64          image_base;
    DWORD64          image_size;
    VmpSidecarModule modules[VMP_MAX_MODULES];
    int              module_count;
    BYTE             iat[0x400];
    int              iat_len;
    BYTE             ht[0x1000];
    int              ht_len;
    DWORD64          stack_base;
    DWORD64          stack_limit;
    DWORD64          stack_size;
    DWORD64          regs[17];
    int              have_regs;
} VmpSidecar;

int vmp_sidecar_load(VmpSidecar *sc, const char *path);

int vmp_snapshot_load(VmpEmulator *e, const char *dump_path, const char *sidecar_path, VmpSidecar *sc_out);
int vmp_snapshot_rebuild_imports(VmpEmulator *e, const char *out_path);
int vmp_snapshot_stack_load(VmpEmulator *e, const char *stack_path, DWORD64 base);
int vmp_snapshot_smt_cross(VmpEmulator *e, const char *dump_path,
                           const char *out_dir, const char *target_name);

#define VMP_LIVE_OK              0
#define VMP_LIVE_ERR_OS         1
#define VMP_LIVE_ERR_CREATE     2
#define VMP_LIVE_ERR_OPEN       3
#define VMP_LIVE_ERR_IO         4
#define VMP_LIVE_ERR_NOMEM      5
#define VMP_LIVE_ERR_EXITED      6

int  vmp_live_capture(const char *exe_path, const char *out_dir,
                      int warmup_ms, int decrypt_timeout_ms,
                      int settle_ms, int poll_ms, int keep_running);
int  vmp_live_sidecar_write(const char *path, const char *tag, DWORD pid,
                            DWORD64 image_base, DWORD64 image_size,
                            const VmpSidecarModule *mods, int mod_count,
                            const BYTE *iat, int iat_len,
                            const BYTE *ht, int ht_len,
                            DWORD64 stack_base, DWORD64 stack_limit,
                            DWORD64 stack_size,
                            const DWORD64 *regs);
const char *vmp_live_tag(int idx);
int vmp_live_tag_count(void);
const char *vmp_live_error(int code);

typedef struct {
    char pe_path[MAX_PATH];
    char out_dir[MAX_PATH];
    char live_dump[MAX_PATH];
    char sidecar[MAX_PATH];
    DWORD64 live_entry_rva;
    int     have_live_entry;
    char    live_stack[MAX_PATH];
    DWORD64 live_stack_base;
    DWORD64 max_steps;
    int     timeout_s;
    int     run_lift;
    int     run_smt;
} VmpDevirtOptions;

int vmpdevirt_run(VmpDevirtOptions *opt);
int vmp_live_capture_cli(const char *exe_path, const char *out_dir,
                         int warmup_ms, int decrypt_timeout_ms,
                         int settle_ms, int poll_ms, int keep_running);

#endif
