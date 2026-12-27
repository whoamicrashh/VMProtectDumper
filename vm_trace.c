


















#include "vm_devirt.h"

#ifdef VMP_UNICORN

#include <unicorn/unicorn.h>
#include <unicorn/x86.h>


static const int g_tr_regs[16] = {
    UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RBX,
    UC_X86_REG_RSP, UC_X86_REG_RBP, UC_X86_REG_RSI, UC_X86_REG_RDI,
    UC_X86_REG_R8,  UC_X86_REG_R9,  UC_X86_REG_R10, UC_X86_REG_R11,
    UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15
};

static void tr_fill_prev_next(VmRecorder *r, DWORD64 addr)
{
    if (r->ctrl_count > 0) {
        VmTrCtrl *p = &r->ctrl[r->ctrl_count - 1];
        if (!p->has_next) {
            p->has_next = 1;
            p->next_addr = addr;
        }
    }
}

static void tr_hook_code(uc_engine *uc, DWORD64 address, uint32_t size, void *ud)
{
    VmRecorder *r = (VmRecorder *)ud;
    tr_fill_prev_next(r, address);

    /* defensive: unicorn can invoke a code hook with a garbage size when the
       emulated flow jumps through corrupted state (e.g. a flipped VM
       dispatch decrypting to a junk address). A real x86 instruction is
       1..15 bytes; anything else is corruption - stop the run instead of
       journaling it (memset with a negative length would crash the host). */
    if (size == 0 || size > VMTR_MAX_BYTES) {
        uc_emu_stop(uc);
        return;
    }

    if (r->insn_count < r->insn_cap) {
        int len = (int)size;
        if (len > VMTR_MAX_BYTES) len = VMTR_MAX_BYTES;
        VmTrInsn *t = &r->insns[r->insn_count++];
        t->addr = address;
        t->len = (BYTE)len;
        if (uc_mem_read(uc, address, t->bytes, len) != UC_ERR_OK)
            memset(t->bytes, 0, len);
    } else {
        r->insn_full = 1;
    }

    BYTE buf[VMTR_MAX_BYTES];
    int have = 0;
    if (size && uc_mem_read(uc, address, buf, size > 15 ? 15 : size) == UC_ERR_OK)
        have = 1;
    VdecInsn di;
    memset(&di, 0, sizeof(di));
    int decoded = have ? vdec_decode(buf, size > 15 ? 15 : (int)size, &di) : 0;
    if (!decoded || di.op_class == VDEC_OP_OTHER ||
        di.op_class == VDEC_OP_NOP)
        return;

    if (r->ctrl_count < r->ctrl_cap) {
        VmTrCtrl *c = &r->ctrl[r->ctrl_count++];
        memset(c, 0, sizeof(*c));
        c->seq = r->insn_count - 1;
        c->addr = address;
        switch (di.op_class) {
        case VDEC_OP_JCC: c->kind = VMTR_CTRL_JCC; break;
        case VDEC_OP_JMP: c->kind = di.is_indirect ? VMTR_CTRL_JMP_IND
                                                   : VMTR_CTRL_JMP; break;
        case VDEC_OP_CALL: c->kind = di.is_indirect ? VMTR_CTRL_CALL_IND
                                                     : VMTR_CTRL_CALL; break;
        case VDEC_OP_RET:  c->kind = VMTR_CTRL_RET; break;
        default:           c->kind = VMTR_CTRL_OTHER_IND; break;
        }
        for (int i = 0; i < 16; i++)
            uc_reg_read(uc, g_tr_regs[i], &c->regs[i]);
        uint32_t ef = 0;
        uc_reg_read(uc, UC_X86_REG_EFLAGS, &ef);
        c->eflags = ef;
    } else {
        r->ctrl_full = 1;
    }
}

static void tr_hook_write(uc_engine *uc, uc_mem_type type, DWORD64 address,
                          int size, DWORD64 value, void *ud)
{
    (void)uc; (void)type;
    VmRecorder *r = (VmRecorder *)ud;
    if (r->write_count >= r->write_cap) {
        r->write_full = 1;
        return;
    }
    VmTrWrite *w = &r->writes[r->write_count++];
    w->addr = address;
    w->size = (BYTE)(size > 255 ? 255 : size);
    w->value = value;
    w->seq = r->insn_count ? r->insn_count - 1 : 0;
    w->partial = (size > 8) ? 1 : 0;
}

VmRecorder *vmtr_attach(VmpEmulator *e, DWORD64 insn_cap,
                        DWORD64 write_cap, DWORD64 ctrl_cap)
{
    uc_engine *uc = (uc_engine *)vmp_emu_uc_handle(e);
    if (!uc) return NULL;
    VmRecorder *r = (VmRecorder *)calloc(1, sizeof(VmRecorder));
    if (!r) return NULL;
    r->emu = e;
    r->insn_cap = insn_cap ? insn_cap : 4000000;
    r->write_cap = write_cap ? write_cap : 2000000;
    r->ctrl_cap = ctrl_cap ? ctrl_cap : 400000;
    r->insns = (VmTrInsn *)calloc((size_t)r->insn_cap, sizeof(VmTrInsn));
    r->writes = (VmTrWrite *)calloc((size_t)r->write_cap, sizeof(VmTrWrite));
    r->ctrl = (VmTrCtrl *)calloc((size_t)r->ctrl_cap, sizeof(VmTrCtrl));
    if (!r->insns || !r->writes || !r->ctrl) {
        free(r->insns); free(r->writes); free(r->ctrl); free(r);
        return NULL;
    }
    uc_hook hh;
    if (uc_hook_add(uc, &hh, UC_HOOK_CODE, tr_hook_code, r, 1, 0) != UC_ERR_OK) {
        vmtr_detach(r);
        return NULL;
    }
    r->uc_hook_h[0] = (void *)(uintptr_t)hh;
    if (uc_hook_add(uc, &hh, UC_HOOK_MEM_WRITE, tr_hook_write, r, 1, 0) == UC_ERR_OK)
        r->uc_hook_h[1] = (void *)(uintptr_t)hh;
    r->attached = 1;
    return r;
}

void vmtr_reset(VmRecorder *r)
{
    if (!r) return;
    r->insn_count = 0;
    r->write_count = 0;
    r->ctrl_count = 0;
    r->insn_full = r->write_full = r->ctrl_full = 0;
}

void vmtr_note_run(VmRecorder *r, DWORD64 entry_va, int use_args,
                   const DWORD64 args[4], DWORD64 flags, int ctx_run,
                   const DWORD64 ctx_regs[17], const char *stack_path,
                   DWORD64 stack_limit, int max_steps)
{
    if (!r) return;
    r->run_entry_va = entry_va;
    r->run_use_args = use_args ? 1 : 0;
    for (int i = 0; i < 4; i++)
        r->run_args[i] = args ? args[i] : 0;
    r->run_flags = flags;
    r->run_ctx = ctx_run ? 1 : 0;
    for (int i = 0; i < 17; i++)
        r->run_ctx_regs[i] = ctx_regs ? ctx_regs[i] : 0;
    if (stack_path)
        snprintf(r->run_stack_path, sizeof(r->run_stack_path), "%s", stack_path);
    else
        r->run_stack_path[0] = 0;
    r->run_stack_limit = stack_limit;
    r->run_max_steps = max_steps;
}

void vmtr_detach(VmRecorder *r)
{
    if (!r) return;
    r->attached = 0;
    free(r->insns);
    free(r->writes);
    free(r->ctrl);
    r->insns = NULL;
    r->writes = NULL;
    r->ctrl = NULL;
    free(r);
}

void vmtr_free(VmRecorder *r)
{
    vmtr_detach(r);
}



#define VMTR_MAGIC 0x52544D56u

int vmtr_save(VmRecorder *r, const char *path)
{
    if (!r) return 0;
    FILE *f = fopen(path, "wb");
    if (!f) return 0;
    unsigned int magic = VMTR_MAGIC, ver = 3;
    fwrite(&magic, 4, 1, f);
    fwrite(&ver, 4, 1, f);
    fwrite(&r->insn_count, sizeof(DWORD64), 1, f);
    fwrite(&r->write_count, sizeof(DWORD64), 1, f);
    fwrite(&r->ctrl_count, sizeof(DWORD64), 1, f);
    if (r->insn_count) fwrite(r->insns, sizeof(VmTrInsn), (size_t)r->insn_count, f);
    if (r->write_count) fwrite(r->writes, sizeof(VmTrWrite), (size_t)r->write_count, f);
    if (r->ctrl_count) fwrite(r->ctrl, sizeof(VmTrCtrl), (size_t)r->ctrl_count, f);
    /* ver 3 tail: live artifacts + the exact linear-run reproduction block */
    fwrite(r->live_dump_path, 1, sizeof(r->live_dump_path), f);
    fwrite(r->live_sidecar_path, 1, sizeof(r->live_sidecar_path), f);
    fwrite(r->run_stack_path, 1, sizeof(r->run_stack_path), f);
    {
        DWORD64 run[10];
        run[0] = r->run_stack_limit;
        run[1] = r->run_entry_va;
        run[2] = r->run_args[0];
        run[3] = r->run_args[1];
        run[4] = r->run_args[2];
        run[5] = r->run_args[3];
        run[6] = r->run_flags;
        run[7] = (DWORD64)r->run_use_args;
        run[8] = (DWORD64)r->run_ctx;
        run[9] = (DWORD64)r->run_max_steps;
        fwrite(run, sizeof(DWORD64), 10, f);
        fwrite(r->run_ctx_regs, sizeof(DWORD64), 17, f);
    }
    fclose(f);
    return 1;
}

VmRecorder *vmtr_load(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    unsigned int magic = 0, ver = 0;
    DWORD64 n[3];
    if (fread(&magic, 4, 1, f) != 1 || magic != VMTR_MAGIC ||
        fread(&ver, 4, 1, f) != 1 ||
        (ver != 2 && ver != 3) ||
        fread(n, 8, 3, f) != 3) {
        fclose(f);
        return NULL;
    }
    VmRecorder *r = (VmRecorder *)calloc(1, sizeof(VmRecorder));
    if (!r) { fclose(f); return NULL; }
    r->insn_count = n[0];
    r->write_count = n[1];
    r->ctrl_count = n[2];
    r->insn_cap = n[0] ? n[0] : 1;
    r->write_cap = n[1] ? n[1] : 1;
    r->ctrl_cap = n[2] ? n[2] : 1;
    r->insns = (VmTrInsn *)calloc((size_t)r->insn_cap, sizeof(VmTrInsn));
    r->writes = (VmTrWrite *)calloc((size_t)r->write_cap, sizeof(VmTrWrite));
    r->ctrl = (VmTrCtrl *)calloc((size_t)r->ctrl_cap, sizeof(VmTrCtrl));
    if (!r->insns || !r->writes || !r->ctrl) {
        vmtr_detach(r);
        fclose(f);
        return NULL;
    }
    if (r->insn_count &&
        fread(r->insns, sizeof(VmTrInsn), (size_t)r->insn_count, f) != (size_t)r->insn_count) {
        vmtr_detach(r); fclose(f); return NULL;
    }
    if (r->write_count &&
        fread(r->writes, sizeof(VmTrWrite), (size_t)r->write_count, f) != (size_t)r->write_count) {
        vmtr_detach(r); fclose(f); return NULL;
    }
    if (r->ctrl_count &&
        fread(r->ctrl, sizeof(VmTrCtrl), (size_t)r->ctrl_count, f) != (size_t)r->ctrl_count) {
        vmtr_detach(r); fclose(f); return NULL;
    }
    if (ver >= 3) {
        if (fread(r->live_dump_path, 1, sizeof(r->live_dump_path), f) != sizeof(r->live_dump_path) ||
            fread(r->live_sidecar_path, 1, sizeof(r->live_sidecar_path), f) != sizeof(r->live_sidecar_path) ||
            fread(r->run_stack_path, 1, sizeof(r->run_stack_path), f) != sizeof(r->run_stack_path)) {
            vmtr_detach(r); fclose(f); return NULL;
        }
        DWORD64 run[10];
        if (fread(run, sizeof(DWORD64), 10, f) != 10 ||
            fread(r->run_ctx_regs, sizeof(DWORD64), 17, f) != 17) {
            vmtr_detach(r); fclose(f); return NULL;
        }
        r->run_stack_limit = run[0];
        r->run_entry_va    = run[1];
        r->run_args[0]     = run[2];
        r->run_args[1]     = run[3];
        r->run_args[2]     = run[4];
        r->run_args[3]     = run[5];
        r->run_flags       = run[6];
        r->run_use_args    = (int)run[7];
        r->run_ctx         = (int)run[8];
        r->run_max_steps   = (int)run[9];
    }
    fclose(f);
    return r;
}

VmpEmulator *vmtr_recycle_emu(VmRecorder *r, const char *pe_path)
{
    if (!r) return NULL;
    VmpEmulator *e = vmp_emu_create(pe_path, 1000000);
    if (!e) return NULL;




    DWORD64 replayed = 0, skipped = 0;
    for (DWORD64 i = 0; i < r->write_count; i++) {
        VmTrWrite *w = &r->writes[i];
        if (w->partial || !w->size) { skipped++; continue; }
        vmp_emu_ensure_mem(e, w->addr, w->size);
        if (vmp_emu_write_mem(e, w->addr, &w->value, w->size))
            replayed++;
        else
            skipped++;
    }
    (void)replayed; (void)skipped;

    if (r->ctrl_count > 0) {
        DWORD64 regs[17];
        vmp_emu_set_regs_intel(e, r->ctrl[0].regs);
        vmp_emu_regs(e, regs);
        regs[16] = r->ctrl[0].addr;
        vmp_emu_set_regs(e, regs);
    }
    return e;
}

#else

VmRecorder *vmtr_attach(VmpEmulator *e, DWORD64 a, DWORD64 b, DWORD64 c)
{ (void)e; (void)a; (void)b; (void)c; return NULL; }
void vmtr_detach(VmRecorder *r) { free(r); }
void vmtr_reset(VmRecorder *r) { (void)r; }
int vmtr_save(VmRecorder *r, const char *p) { (void)r; (void)p; return 0; }
VmRecorder *vmtr_load(const char *p) { (void)p; return NULL; }
void vmtr_free(VmRecorder *r) { free(r); }
VmpEmulator *vmtr_recycle_emu(VmRecorder *r, const char *p)
{ (void)r; (void)p; return NULL; }

#endif
