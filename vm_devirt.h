#ifndef VM_DEVIRT_H
#define VM_DEVIRT_H




















#include "vmpdevirt.h"
#include <stdint.h>

#ifdef _WIN32
#define VMC_FORK_TRACE_PATH "vmc_last_fork_trace.bin"
#else
#define VMC_FORK_TRACE_PATH "/tmp/vmc_last_fork_trace.bin"
#endif

#ifdef __cplusplus
extern "C" {
#endif







const char *vdec_reg_name(int idx);

enum {
    VDEC_OP_OTHER = 0,
    VDEC_OP_JMP, VDEC_OP_JCC, VDEC_OP_CALL, VDEC_OP_RET,
    VDEC_OP_NOP,
};

enum {
    VDEC_INS_OTHER = 0, VDEC_INS_MOV, VDEC_INS_MOVZX, VDEC_INS_MOVSX,
    VDEC_INS_MOVSXD, VDEC_INS_LEA, VDEC_INS_XCHG, VDEC_INS_ADD,
    VDEC_INS_ADC, VDEC_INS_SUB, VDEC_INS_SBB, VDEC_INS_AND, VDEC_INS_OR,
    VDEC_INS_XOR, VDEC_INS_SHL, VDEC_INS_SHR, VDEC_INS_SAR, VDEC_INS_ROL,
    VDEC_INS_ROR, VDEC_INS_INC, VDEC_INS_DEC, VDEC_INS_NOT, VDEC_INS_NEG,
    VDEC_INS_CMP, VDEC_INS_TEST, VDEC_INS_SETCC, VDEC_INS_CMOVCC,
    VDEC_INS_PUSH, VDEC_INS_POP, VDEC_INS_CALL_, VDEC_INS_RET_,
    VDEC_INS_JMP_, VDEC_INS_JCC_, VDEC_INS_LEAVE, VDEC_INS_CDQ,
    VDEC_INS_CDQE, VDEC_INS_CWDE, VDEC_INS_NOP_, VDEC_INS_BT,
    VDEC_INS_MUL, VDEC_INS_IMUL, VDEC_INS_RDTSC, VDEC_INS_PUSHF,
    VDEC_INS_POPF,
};

enum { VDEC_T_NONE = 0, VDEC_T_REG, VDEC_T_MEM, VDEC_T_IMM };

typedef struct {
    BYTE type;
    BYTE reg;
    BYTE base;
    BYTE index;
    BYTE scale;
    BYTE access;
    BYTE riprel;
    BYTE size;
    DWORD  disp;
    DWORD64 imm;
} VdecOperand;

typedef struct {
    const char *mnemonic;
    int   op_class;
    int   insn;
    int   cc;
    int   is_indirect;
    int   is_conditional;
    int   has_riprel;
    int   len;
    BYTE  bytes[16];
    VdecOperand ops[4];
    int   op_count;
} VdecInsn;

int         vdec_decode(const BYTE *code, int max_len, VdecInsn *out);
int         vdec_decode_ex(const BYTE *code, int max_len, VdecInsn *out,
                          int force_builtin);
const char *vdec_backend_name(void);
int         vdec_capstone_active(void);

int         vdec_decode_at(const BYTE *code, int max_len, VdecInsn *out);





#define VMTR_MAX_BYTES 16

typedef struct {
    DWORD64 addr;
    BYTE    len;
    BYTE    bytes[VMTR_MAX_BYTES];
} VmTrInsn;

typedef struct {
    DWORD64 addr;
    DWORD64 value;
    DWORD64 seq;
    BYTE    size;
    BYTE    partial;
} VmTrWrite;

enum {
    VMTR_CTRL_JCC = 1,
    VMTR_CTRL_JMP,
    VMTR_CTRL_CALL,
    VMTR_CTRL_RET,
    VMTR_CTRL_JMP_IND,
    VMTR_CTRL_CALL_IND,
    VMTR_CTRL_OTHER_IND,
};

typedef struct {
    DWORD64 seq;
    DWORD64 addr;
    BYTE    kind;
    BYTE    has_next;
    DWORD64 next_addr;
    DWORD64 regs[16];
    unsigned int eflags;
} VmTrCtrl;

typedef struct VmRecorder {

    char live_dump_path[MAX_PATH];
    char live_sidecar_path[MAX_PATH];
    VmTrInsn *insns;  DWORD64 insn_count;  DWORD64 insn_cap;  int insn_full;

    VmTrWrite *writes; DWORD64 write_count; DWORD64 write_cap; int write_full;

    VmTrCtrl  *ctrl;   DWORD64 ctrl_count;  DWORD64 ctrl_cap;  int ctrl_full;

    VmpEmulator *emu;
    void   *uc_hook_h[4];
    int     attached;

    /* exact reproduction parameters of the recorded linear run: concolic
       forks and reloaded traces use them to rebuild the identical starting
       state (live snapshot + stack + entry context) instead of the encrypted
       file image — without these a fork of a live run executes garbage. */
    char    run_stack_path[MAX_PATH];
    DWORD64 run_stack_limit;      /* 0 = no stack dump */
    DWORD64 run_entry_va;
    DWORD64 run_args[4];
    DWORD64 run_flags;
    int     run_use_args;         /* 1 = run_args()/flags, 0 = plain run() */
    int     run_ctx;              /* 1 = continue at captured regs */
    DWORD64 run_ctx_regs[17];     /* rax..r15 + rip */
    int     run_max_steps;
} VmRecorder;

VmRecorder *vmtr_attach(VmpEmulator *e, DWORD64 insn_cap,
                        DWORD64 write_cap, DWORD64 ctrl_cap);
void        vmtr_detach(VmRecorder *r);
void        vmtr_reset(VmRecorder *r);
void        vmtr_note_run(VmRecorder *r, DWORD64 entry_va, int use_args,
                         const DWORD64 args[4], DWORD64 flags, int ctx_run,
                         const DWORD64 ctx_regs[17], const char *stack_path,
                         DWORD64 stack_limit, int max_steps);
int         vmtr_save(VmRecorder *r, const char *path);
VmRecorder *vmtr_load(const char *path);
void        vmtr_free(VmRecorder *r);
VmpEmulator *vmtr_recycle_emu(VmRecorder *r, const char *pe_path);





typedef int (*VmsxReadMem)(void *ud, DWORD64 addr, BYTE *buf, int n);

typedef struct VmSymState VmSymState;

VmSymState *vmsx_new(VmsxReadMem rd, void *ud);
VmSymState *vmsx_new_ctx(VmsxReadMem rd, void *ud, void *external_ctx);
void        vmsx_free(VmSymState *S);
void        vmsx_reset(VmSymState *S);
void        vmsx_set_reg64(VmSymState *S, int reg, DWORD64 v);
DWORD64     vmsx_reg64(VmSymState *S, int reg);
void        vmsx_set_eflags(VmSymState *S, unsigned int eflags);
unsigned int  vmsx_eflags(VmSymState *S);


int         vmsx_seed_reg(VmSymState *S, int reg, const char *name);
int         vmsx_reg_symbolic(VmSymState *S, int reg);


int         vmsx_exec(VmSymState *S, const BYTE *bytes, int len,
                      DWORD64 addr, int jcc_taken);

int         vmsx_jump_symbolic(VmSymState *S);
DWORD64     vmsx_jump_target(VmSymState *S);
int         vmsx_stopped(VmSymState *S);
int         vmsx_diverged(VmSymState *S);
int         vmsx_have_jump(VmSymState *S);

int         vmsx_write_count(VmSymState *S);
int         vmsx_write_at(VmSymState *S, int i, DWORD64 *addr, DWORD64 *val,
                          int *symbolic_addr);
int         vmsx_write_deps(VmSymState *S, int i, int *addr_deps, int *val_deps);
int         vmsx_load_count(VmSymState *S);
int         vmsx_load_at(VmSymState *S, int i, DWORD64 *addr, DWORD64 *val,
                       int *size);

int         vmsx_has_symbolic_store_addr(VmSymState *S);

int         vmsx_has_symbolic_load_addr(VmSymState *S);

int         vmsx_jump_depends_on(VmSymState *S, int reg);

int         vmsx_mem_depends_on(VmSymState *S, int reg);

int         vmsx_z3_active(void);
const char *vmsx_jump_expr_str(VmSymState *S);
const char *vmsx_stop_reason(VmSymState *S);



int         vmsx_concolic_stopped(VmSymState *S);
void        vmsx_continue(VmSymState *S);
int         vmsx_reg_sym(VmSymState *S, int reg);
void        vmsx_set_branch_cb(VmSymState *S, void *cb, void *ud);
void       *vmsx_seed_mem_byte(VmSymState *S, DWORD64 addr, const char *name);


typedef struct VmsReplay VmsReplay;
VmsReplay  *vms_replay_open(VmRecorder *r, const char *pe_path);
void        vms_replay_close(VmsReplay *rp);
VmpEmulator *vms_replay_emu(VmsReplay *rp);
DWORD64      vms_replay_image_base(VmsReplay *rp);
int         vms_replay_seek(VmsReplay *rp, DWORD64 seq);
int         vms_replay_read(void *ud, DWORD64 addr, BYTE *buf, int n);





#define VMMAX_CAND 16

typedef struct {
    int      found;
    char     reason[256];
    int      vip_reg;
    int      vsp_reg;
    int      ctx_reg;
    int      base_reg;
    int      carrier_reg;
    int      carrier_poly;
    char     dispatch_kind[64];
    DWORD64  handler_table_va;
    DWORD    handler_table_rva;
    int      handler_table_count;
    int      handler_count;
    int      dispatch_count;
    int      predicted_ok;
    double   prediction_rate;

    DWORD64  first_dispatch_addr;
    DWORD64  last_dispatch_addr;

    DWORD64  entry_regs[16];
    unsigned int entry_eflags;
    DWORD64  entry_vip;

    /* poly (stack-carried dispatch) VM-stack model, derived from the trace:
       vsp at depth 0, the VM register-file base (fixed frame slots), the
       dispatch scratch zone and the observed rolling-key transforms */
    DWORD64  vm_stack_base;
    DWORD64  vm_ctx_base;
    int      vm_ctx_slots;
    DWORD64  vm_scratch_lo, vm_scratch_hi;
    DWORD64  vm_entry_va;
    int      vm_poly;

    struct {
        int      reg;
        char     op[8];
        DWORD64  k;
        int      steps;
        int      total;
        DWORD64  handler_rva;
    } rolling[16];
    int      rolling_count;
} VmModel;

int  vmm_build(VmRecorder *r, const char *pe_path, VmModel *m);
int  vmm_write_json(const VmModel *m, const char *path);
int  vmm_reg_index(const char *name);





#define VMH_MAX_INSTANCES 262144

typedef struct {
    DWORD64 handler_rva;
    DWORD64 vip_in, vip_out;
    DWORD64 vsp_in, vsp_out;
    DWORD64 entry_regs[16];
    DWORD64 exit_regs[16];
    unsigned int entry_eflags, exit_eflags;
    DWORD64 write_idx_first, write_idx_last;
    int      insn_first, insn_count;
} VmHandlerExec;

typedef struct {
    VmHandlerExec *exec;
    DWORD64        count;
    int            truncated;

    struct {
        DWORD64 handler_rva;
        int     instances;
        int     consistent;
        int64_t vip_delta_mode;
        int64_t vsp_delta_mode;
        int     writes_mode;
        char    pattern_hint[32];
    } agg[1024];
    int agg_count;
} VmHandlerStats;

int  vmh_extract(VmRecorder *r, VmModel *m, VmHandlerStats *out);
int  vmh_write_json(VmRecorder *r, VmModel *m, VmHandlerStats *h, const char *path);





typedef struct {
    int      ok;
    BYTE    *code;
    DWORD64  code_size;
    DWORD64  entry_offset;
    struct {
        DWORD64 trace_seq;
        DWORD64 orig_addr;
        DWORD64 new_off;
        DWORD64 orig_entry_regs[16];
    } blocks[8192];
    int      block_count;
    DWORD64  external_refs[512];
    int      external_ref_count;
    int      dispatch_eliminated;
    int      riprel_fixups;
    char     error[192];
} VmRecompile;

int  vmr_build(VmRecorder *r, VmModel *m, VmRecompile *out);
int  vmr_write_bin(const VmRecompile *rc, const char *path);
void vmr_free(VmRecompile *rc);

int  vmr_step_diff(VmRecorder *r, VmModel *m, VmRecompile *rc,
                   const char *pe_path, const char *out_json);


int  vmr_native_exec(VmRecompile *rc, const char *pe_path, VmModel *m,
                     const char *out_json);




/* P1.5-pre: branch inventory over the recorded chain. For every handler whose
   successor varies across executions, the inventory tries to prove which
   observable input (vstack byte/qword at entry, eflags, a model register)
   predicts the successor, and records the observed (value -> successor) map.
   This is what makes stack-carried (poly) VM branches forkable for concolic. */
#define VMB_MAX_BRANCHES 256
#define VMB_MAX_SUCC     8

typedef struct {
    int      is_branch;
    DWORD64  handler_rva;
    int      cond_kind;      /* 0=byte-slot, 1=qword-slot, 2=eflags, 3=key-reg */
    DWORD64  cond_addr;     /* slot VA (0 for eflags / reg) */
    int      cond_reg;      /* for kind==3 */
    int      instances;
    int      successors;
    struct {
        DWORD64 value;
        DWORD64 to_rva;
        int     count;
        int     wp_occurrence;   /* for concolic: the # of the byte write to
                                    cond_addr that produced this value */
        DWORD64 wp_invert_to;    /* value to patch in so the other side runs */
    } succ[VMB_MAX_SUCC];
    char     detail[96];
} VmBranchInfo;

typedef struct {
    VmBranchInfo br[VMB_MAX_BRANCHES];
    int count;
    int multi_successor_handlers;
    int proven_branches;
    int total_handlers;
    DWORD64 total_instances;
} VmBranchInventory;

int vmb_scan(VmRecorder *r, VmModel *m, VmHandlerStats *h,
             VmBranchInventory *out);
int vmb_write_json(const VmBranchInventory *b, const char *path);


typedef struct {
    DWORD64 branch_rva;     /* 0 when the fork was not inventory-driven */
    DWORD64 cond_addr;      /* patched byte slot VA (0 for eflags branches) */
    int     wp_occurrence;  /* which write of cond_addr was patched */
    DWORD64 wp_invert_to;   /* value patched in (the other side's value) */
    int     flip_mode;      /* 0 = byte-slot patch, 1 = machine-jcc flip */
    DWORD64 flip_jcc_va;    /* flip_mode 1: the conditional-jump VA flipped */
    DWORD64 flip_force_to;  /* flip_mode 1: the RIP forced at the flip */
} VmForkInfo;

typedef struct {
    DWORD64 input_va;
    DWORD64 input_len;
    int     max_forks;
    int     max_depth;
    DWORD64 insn_budget;
    int     time_budget_s;

    int     forks;
    int     z3_queries, z3_sat, z3_unsat;
    DWORD64 blocks_linear;
    DWORD64 blocks_concolic;
    int     new_blocks;
    int     new_handler_ids;
    DWORD64 handler_ids_linear;
    DWORD64 handler_ids_concolic;
    /* stack-variant (poly) support: which fork points were used and where
       each fork trace was written (the caller merges them into the model) */
    int     branch_forks;
    int     jcc_forks;
    int     fork_traces;
    char    fork_trace_paths[32][MAX_PATH];
    /* per-executed-fork metadata (filled for inventory-kind forks): which
       branch handler was flipped, which byte slot / occurrence was patched
       and to what value - the P2.5 fork merge uses this to splice the fork
       chain into the linear op chain as a structural if/else */
    VmForkInfo forks_info[32];
    int     forks_info_n;
    char    reason[192];
    char    error[192];
} VmConcolicResult;

int  vmc_run(const char *pe_path, VmRecorder *lin, VmModel *m,
             DWORD64 input_va, DWORD64 input_len,
             int max_forks, int max_depth, DWORD64 insn_budget, int time_s,
             VmBranchInventory *branches, VmConcolicResult *out);
int  vmc_write_json(const VmConcolicResult *c, const char *path);



#define VMS_MAX_HANDLERS 512
#define VMS_MAX_EFFECTS  64

typedef struct {
    int      matched;
    char     pattern[48];
    char     class_name[24];
    int      vip_delta;
    int      vsp_delta;
    int64_t  imm;
    int      size;
    char     effects[VMS_MAX_EFFECTS][96];
    int      effect_count;
    char     detail[160];
    /* instance-weighted evidence (poly mode): how many executions of this
       handler were replayed, how many voted for the winning pattern, and the
       per-instance variant patterns seen (debug) */
    int      instances_voted;
    int      instances_total;
    int      variants;
} VmSemantics;

typedef struct {
    VmSemantics sem[VMS_MAX_HANDLERS];
    DWORD64     handler_rva[VMS_MAX_HANDLERS];
    int         count;
    int         matched;
    int         agreed_with_trace;
    int         total_instances;
    long long   matched_instances;
    long long   agreed_instances;
} VmSemanticsSet;

int  vms_analyze(VmRecorder *r, const char *pe_path, VmModel *m,
                 VmHandlerStats *h, VmSemanticsSet *out,
                 VmBranchInventory *branches);
int  vms_write_json(const VmSemanticsSet *s, const char *path);

/* ---- VM-stack model: per-instance semantic effect extraction -------------
   Replays ONE handler execution from the recorded state and returns its full
   effect list (stores with zones/sizes, loads with addresses/values, native
   call boundaries, own-ret exits). This is the atom of the stack-bytecode
   model: the "bytecode" of a stack-carried (poly) VM lives on the machine
   stack, so the program is reconstructed from per-instance effects chained
   along the recorded execution order. */
#define VMIS_MAX_ST 8
#define VMIS_MAX_LD 16

typedef struct {
    int          ok;
    int          call_boundary;       /* instance crossed a native call */
    int          own_ret;             /* instance returned out of the VM */
    char         pattern[48];         /* per-instance classification */
    char         class_name[24];
    int64_t      vsp_delta;
    int64_t      imm;                 /* pushed / cmp value when shape is exact */
    /* semantic stores (scratch-zone dispatch writes excluded), journal order */
    int          st_n;
    DWORD64      st_addr[VMIS_MAX_ST];
    DWORD64      st_val[VMIS_MAX_ST];
    int          st_sz[VMIS_MAX_ST];
    int          st_zone[VMIS_MAX_ST];  /* Z_VSTACK/Z_CTX/Z_OTHER (see below) */
    /* loads observed by the symbolic replay, replay order */
    int          ld_n;
    DWORD64      ld_addr[VMIS_MAX_LD];
    DWORD64      ld_val[VMIS_MAX_LD];
    int          ld_sz[VMIS_MAX_LD];
    int          ld_zone[VMIS_MAX_LD];
} VmInstSem;

/* zone ids shared with the poly classifier in vm_semantics.c */
#define VMIS_Z_VSTACK 0
#define VMIS_Z_CTX    1
#define VMIS_Z_SCRATCH 2
#define VMIS_Z_OTHER  3

int vms_instance_sem(VmRecorder *r, VmsReplay *rp, VmModel *m,
                     VmHandlerExec *x, VmInstSem *out);





typedef struct {
    DWORD64 handler_rva;
    DWORD64 to_rva;
    int     count;
    char    condition[48];
} VmCfgEdge;

typedef struct {
    VmCfgEdge edges[4096];
    int       edge_count;
    DWORD64   nodes[256];
    int       node_count;
    int       trace_edges;
    int       concolic_edges;
} VmCfg;

int  vmcfg_build(VmHandlerStats *h, VmModel *m, VmSemanticsSet *sem,
                 VmCfg *cfg);
int  vmcfg_merge_concolic(VmCfg *cfg, VmRecorder *fork_trace);
int  vmcfg_write(const VmCfg *cfg, const char *json_path, const char *dot_path);









typedef struct {
    int      generated;
    char     path_source[MAX_PATH];
    int      validation_compiled;
    int      validation_ran;
    DWORD64  states_compared;
    DWORD64  mismatches;
    char     verdict[96];
    char     error[256];
    int      has_loop;
    int      has_if_else;
    int      has_call;
    int      named_vars;
    int      pseudo_ops;
    int      degraded;          /* partial listing, not validated */
    int      handlers_listed;
    int      instances_listed;
    int      unknown_handlers;
    /* structural branch recovery (P2.5 fork merge) */
    int      branches_structural;   /* if/else (or goto-form) with BOTH sides */
    int      branches_comment;     /* left as annotated comments */
    int      conds_proven;         /* operand-level predicate proven */
    int      conds_pinned;         /* recorded-flag equality pin */
    int      forks_merged;         /* fork chains spliced in */
    int      forks_validated;      /* fork harnesses with 0 mismatches */
    DWORD64  fork_states_compared;
    /* .text VM-entry coverage stage (P2.6) */
    int      entries_generated;    /* functions in devirtualized_pseudocode_-
                                     entries.c */
    int      entries_validated;    /* 0-mismatch entries */
    DWORD64  entry_states_compared;
} VmPseudocode;

int  vmp_run(VmRecorder *r, VmModel *m, VmSemanticsSet *sem, VmCfg *cfg,
             const char *out_dir, const char *pe_path,
             DWORD64 input_va, DWORD64 output_va,
             const BYTE *input_bytes, int input_len,
             VmPseudocode *out);

/* Degraded recovery: a per-handler partial listing (devirtualized_pseudo-
   code_partial.c) built from the trace semantics + branch inventory, for
   manual reversing when full bytecode-driven pseudocode is impossible
   (stack-carried poly dispatch). Marked degraded / not validated. */
int  vmp_run_degraded(VmRecorder *r, VmModel *m, VmSemanticsSet *sem,
                      VmHandlerStats *h, VmBranchInventory *br,
                      VmCfg *cfg, const char *out_dir, const char *pe_path,
                      VmPseudocode *out);
int  vmp_write_json(const VmPseudocode *p, const char *path);

/* ---- Full P2.5 for stack-carried (poly) bytecode: VM-stack model ------------
   Reconstructs the program from the recorded handler chain using the
   per-instance VM-stack effects (vms_instance_sem): a symbolic operand stack
   mirroring the machine VM stack, VM register-file variables (ctx slots),
   value-provenance binding for register-carried results (native call returns,
   memory loads), empirically proven comparison predicates for branches,
   loop structuring over repeated handler periods, and the same mandatory
   validation as the table-driven path: the emitted C compiles, runs, and its
   register assignments are compared step-by-step with the recorded journal
   (native call results pinned to their recorded values - a deterministic
   replay proof of the recovered program for the recorded execution). */
int  vmp_run_poly(VmRecorder *r, VmModel *m, VmHandlerStats *hst,
                  VmSemanticsSet *sem, VmBranchInventory *br,
                  const char (*fork_paths)[MAX_PATH], int fork_n,
                  const VmForkInfo *fork_infos, int fork_infos_n,
                  const char *out_dir, const char *pe_path,
                  VmPseudocode *out);

/* the VM-stack model artifact (vm_stack_model.json): zones, op census,
   binding fidelity, structuring stats */
typedef struct {
    int      ops;
    int      ops_bound;      /* ops whose expression came from provenance,
                                not from a journal constant */
    int      ops_degraded;   /* ops that fell back to concrete constants
                                after a model divergence */
    int      loops;          /* periodic runs structured into for/while */
    int      calls;          /* native call sites */
    int      branches;       /* branch instances observed */
    int      branches_structural;  /* if/else with both sides (fork merge) */
    int      branches_comment;     /* annotated comments, no structure */
    int      conds_proven;         /* operand predicates proven over samples */
    int      conds_pinned;         /* recorded-flag equality pins */
    int      forks_merged;
    int      forks_validated;
    int      forks_mismatches;
    int      blocks;          /* straight-line segments */
    DWORD64  vstack_anchor;
    char     error[192];
} VmStackModelSummary;

int  vmsbc_write_json(const VmStackModelSummary *s, VmModel *m,
                      const char *path);

/* P2.6 (.text VM-entry coverage): decode ONE recorded chain (one .text VM
   entry emulation) into pseudocode functions + its step-assignment ground
   truth, using the same VM-stack model machinery. The caller runs the
   emulation; this appends `static u64 <fn_name>_<seg>(void)` functions to
   `src` and appends the expected `vN=value` stream (one line per assignment,
   in execution order) to `exp_assigns`. Validation (compile + run + step
   compare) is done by the caller over the combined file. */
int  vmsbc_entry_listing(VmRecorder *r, VmModel *m, VmHandlerStats *hst,
                         VmSemanticsSet *sem, VmBranchInventory *br,
                         const char *pe_path, FILE *src, FILE *exp_assigns,
                         const char *fn_name, int pin_prefix,
                         int *out_ops, int *out_segments);

/* per-entry results for vm_entries.json */
typedef struct {
    DWORD64  entry_rva;      /* VM entry (call target) RVA */
    int      call_sites;    /* .text call sites targeting it */
    int      ran;           /* emulation produced a chain */
    int      reused;        /* chain identical to an earlier entry */
    DWORD64  instances;
    int      handlers;
    int      segments;      /* VM entries inside the chain */
    int      ops;
    int      listed;        /* functions emitted into the entries listing */
    int      validated;     /* 0 mismatches in the combined validation */
    DWORD64 states_compared;
    DWORD64 mismatches;
    char     error[96];
} VmEntryResult;

typedef struct {
    int      call_sites;    /* .text call sites into VM buffers */
    int      unique_targets;/* unique VM-entry RVAs */
    int      jmp_tails;     /* jmp-tail entries (counted, not run) */
    int      ran, ran_ok, ran_fail;
    int      reused, no_chain;
    int      listed;        /* entries emitted to the listing */
    int      validated;
    DWORD64  states_compared;
    DWORD64  mismatches;
    char     error[192];
} VmCoverageSummary;

int  vmcov_scan_text(VmpEmulator *e, DWORD64 *out_rvas, int *out_sites,
                     int max, int *out_jmp_tails);
int  vmcov_write_json(const VmEntryResult *rs, int n,
                      const VmCoverageSummary *s, const char *path);





typedef struct {
    int      found;
    DWORD64  loop_head;
    char     op[16];
    int      width;
    int64_t  delta;
    DWORD64  iterations;
    char     closed_form[160];
    int      z3_verified;
    int      agrees_with_run;
    DWORD64  expected, got;
} VmLoopSummary;

int  vml_scan(VmRecorder *r, VmpEmulator *probe_e, VmLoopSummary *out,
              int max_loops);
int  vml_verify_add(DWORD64 acc0, int64_t delta, DWORD64 n, DWORD64 expected);
int  vml_verify_xor(DWORD64 acc0, DWORD64 k, DWORD64 n, DWORD64 expected);
int  vml_verify_rol(DWORD64 acc0, int r, DWORD64 n, DWORD64 expected);

/* rolling_key_outputs.json: the per-handler register transforms (ADD/XOR/ROL
   with their keys) extracted from the trace, plus a Z3 proof of the closed
   form for each op where one exists. */
int  vml_rolling_json(const VmModel *m, const char *path);
int  vml_write_json(const VmLoopSummary *loops, int count, const char *path);





#define SMTZ3_MODEL_CAP 8192



int  smt_z3_solve_smt2(const char *smt2, char *model_out, size_t model_cap,
                       char *err_out, size_t err_cap);
int  smt_z3_available(void);
const char *smtr_z3_version(void);

#define SMT_BACKEND_AUTO   0
#define SMT_BACKEND_Z3     1
#define SMT_BACKEND_BUILTIN 2
void smt_solver_set_backend(int backend);
int  smt_solver_backend(void);
const char *smt_solver_backend_name(void);

#ifdef __cplusplus
}
#endif

#endif
