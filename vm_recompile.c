

























#include "vm_devirt.h"
#include "smtengine.h"
#include <setjmp.h>
#include <signal.h>
#ifndef _WIN32
#include <ucontext.h>
#include <sys/ucontext.h>
#endif

#ifdef VMP_UNICORN
#include <unicorn/unicorn.h>
#include <unicorn/x86.h>
#ifndef _WIN32
#include <sys/mman.h>
#include <unistd.h>
#endif
#endif

#define RC_MAX_BLOCKS 8192

typedef struct {
    DWORD64 seq_from, seq_to;
    DWORD64 orig_addr;
    DWORD64 emit_off;
    DWORD64 dispatch_jmp_off;
    DWORD64 entry_regs[16];
    unsigned int entry_eflags;
} RcBlock;

int vmr_build(VmRecorder *r, VmModel *m, VmRecompile *out)
{
    memset(out, 0, sizeof(*out));
    if (!r || !m || !m->found) {
        snprintf(out->error, sizeof(out->error),
                 "no VM model (%s)", m ? m->reason : "null");
        return 0;
    }




    static int ev[8192];
    int ev_n = 0;
    for (DWORD64 i = 0; i < r->ctrl_count && ev_n < 8192; i++) {
        VmTrCtrl *c = &r->ctrl[i];
        if (c->kind != VMTR_CTRL_JMP_IND || !c->has_next) continue;
        ev[ev_n++] = (int)i;
    }
    if (ev_n < 2) {
        snprintf(out->error, sizeof(out->error), "no dispatch events");
        return 0;
    }


    DWORD64 entry_seq = r->ctrl[ev[0]].seq + 1;
    DWORD64 entry_addr = r->ctrl[ev[0]].next_addr;
    DWORD64 exit_seq = r->insn_count ? r->insn_count - 1 : 0;
    DWORD64 final_regs_at_call[16];
    unsigned int final_eflags = 0;
    int have_call_state = 0;
    for (int i = ev[0] - 1; i >= 0; i--) {
        VmTrCtrl *c = &r->ctrl[i];
        if (c->kind == VMTR_CTRL_CALL && c->has_next) {
            entry_seq = c->seq + 1;
            entry_addr = c->next_addr;
            for (int g = 0; g < 16; g++) final_regs_at_call[g] = c->regs[g];
            final_eflags = c->eflags;
            have_call_state = 1;
            break;
        }
        if (c->kind == VMTR_CTRL_RET) break;
    }
    for (DWORD64 i = ev[ev_n - 1]; i < r->ctrl_count; i++) {
        VmTrCtrl *c = &r->ctrl[i];
        if (c->kind == VMTR_CTRL_RET) { exit_seq = c->seq; break; }
    }


    RcBlock blocks[RC_MAX_BLOCKS];
    int block_count = 0;
    memset(blocks, 0, sizeof(blocks));
    blocks[0].seq_from = entry_seq;
    blocks[0].orig_addr = entry_addr;
    if (have_call_state) {
        for (int g = 0; g < 16; g++) blocks[0].entry_regs[g] = final_regs_at_call[g];
        blocks[0].entry_eflags = final_eflags;
    } else {
        for (int g = 0; g < 16; g++)
            blocks[0].entry_regs[g] = r->ctrl[ev[0]].regs[g];
        blocks[0].entry_eflags = r->ctrl[ev[0]].eflags;
    }

    for (int i = 0; i < ev_n && block_count + 1 < RC_MAX_BLOCKS; i++) {
        VmTrCtrl *d = &r->ctrl[ev[i]];
        blocks[block_count].seq_to = d->seq;
        block_count++;
        if (i + 1 <= ev_n - 1) {
            blocks[block_count].seq_from = d->seq + 1;
            blocks[block_count].orig_addr = d->next_addr;
        } else {

            blocks[block_count].seq_from = d->seq + 1;
            blocks[block_count].orig_addr = d->next_addr;
            blocks[block_count].seq_to = exit_seq;
            block_count++;
            break;
        }
    }
    if (block_count < 2) {
        snprintf(out->error, sizeof(out->error), "blocks %d", block_count);
        return 0;
    }
    if (!blocks[block_count - 1].seq_to)
        blocks[block_count - 1].seq_to = exit_seq;


    DWORD64 cap = 16 * 1024 * 1024;
    BYTE *code = (BYTE *)calloc(1, (size_t)cap);
    if (!code) {
        snprintf(out->error, sizeof(out->error), "oom");
        return 0;
    }
    DWORD64 pos = 0;

    struct { DWORD64 at; DWORD64 target_addr; int kind; int tb; } fix[8192];
    int fix_n = 0;





    for (int b = 0; b < block_count; b++) {
        RcBlock *bk = &blocks[b];
        bk->emit_off = pos;
        for (DWORD64 s = bk->seq_from; s <= bk->seq_to && s < r->insn_count; s++) {
            VmTrInsn *t = &r->insns[s];
            VdecInsn di;
            memset(&di, 0, sizeof(di));
            if (!vdec_decode_ex(t->bytes, t->len, &di, 0)) {
                snprintf(out->error, sizeof(out->error),
                         "decode failed @%llx", (unsigned long long)t->addr);
                free(code);
                return 0;
            }

            if (di.op_class == VDEC_OP_JMP && di.is_indirect) {




                if (b + 1 < block_count && fix_n < 8192) {
                    fix[fix_n].at = pos + 1;
                    fix[fix_n].target_addr = blocks[b + 1].orig_addr;
                    fix[fix_n].kind = 4;
                    fix[fix_n].tb = b + 1;
                    fix_n++;
                } else if (fix_n < 8192) {
                    fix[fix_n].at = pos + 1;
                    fix[fix_n].target_addr = 0;
                    fix[fix_n].kind = 2;
                    fix_n++;
                }
                bk->dispatch_jmp_off = pos;
                code[pos++] = 0xE9;
                for (int i = 0; i < 4; i++) code[pos++] = 0;
                out->dispatch_eliminated++;
                continue;
            }
            if (di.op_class == VDEC_OP_RET) {

                if (fix_n < 8192) {
                    fix[fix_n].at = pos + 1;
                    fix[fix_n].target_addr = 0;
                    fix[fix_n].kind = 2;
                    fix_n++;
                }
                bk->dispatch_jmp_off = pos;
                code[pos++] = 0xE9;
                for (int i = 0; i < 4; i++) code[pos++] = 0;
                continue;
            }
            if (di.op_class == VDEC_OP_CALL && di.is_indirect) {
                VmTrCtrl *cc = NULL;
                for (DWORD64 k = 0; k < r->ctrl_count; k++) {
                    VmTrCtrl *c = &r->ctrl[k];
                    if (c->seq == s && c->has_next) { cc = c; break; }
                }
                DWORD64 tgt = cc ? cc->next_addr : 0;
                BYTE callabs[6] = { 0xFF, 0x15, 0, 0, 0, 0 };
                memcpy(code + pos, callabs, 6);
                pos += 6;
                for (int i = 0; i < 8; i++)
                    code[pos++] = (BYTE)((tgt >> (8 * i)) & 0xFF);
                if (out->external_ref_count < 512 && tgt)
                    out->external_refs[out->external_ref_count++] = tgt;
                continue;
            }
            if (di.is_conditional) {

                VmTrCtrl *cc = NULL;
                for (DWORD64 k = 0; k < r->ctrl_count; k++) {
                    VmTrCtrl *c = &r->ctrl[k];
                    if (c->seq == s && c->has_next) { cc = c; break; }
                }
                DWORD64 fall = t->addr + (DWORD64)di.len;
                DWORD64 tgt = cc ? cc->next_addr : fall;
                code[pos++] = 0x0F;
                code[pos++] = (BYTE)(0x80 | (di.cc & 0x0F));
                if (getenv("VMR_DEBUG") && tgt != fall)
                    printf("[dbg-jcc] seq=%llu addr=%llx taken tgt=%llx "
                           "fall=%llx cc=%d\n",
                           (unsigned long long)s, (unsigned long long)t->addr,
                           (unsigned long long)tgt, (unsigned long long)fall,
                           cc ? 1 : 0);
                if (tgt != fall && fix_n < 8192) {
                    fix[fix_n].at = pos;
                    fix[fix_n].target_addr = tgt;
                    fix[fix_n].kind = 3;
                    fix[fix_n].tb = b;
                    fix_n++;
                }
                for (int i = 0; i < 4; i++) code[pos++] = 0;
                continue;
            }

            BYTE buf[16];
            memcpy(buf, t->bytes, (size_t)di.len);
            if (di.has_riprel) {


                int dpos = di.len - 4;
                if (dpos > 0) {
                    int32_t old = (int32_t)((DWORD)buf[dpos] |
                                            ((DWORD)buf[dpos + 1] << 8) |
                                            ((DWORD)buf[dpos + 2] << 16) |
                                            ((DWORD)buf[dpos + 3] << 24));
                    int64_t target = (int64_t)((int64_t)t->addr + di.len + old);
                    int64_t newrel = target - (int64_t)(pos + di.len);
                    for (int i = 0; i < 4; i++)
                        buf[dpos + i] = (BYTE)(((DWORD64)newrel >> (8 * i)) & 0xFF);
                    out->riprel_fixups++;
                }
            }
            memcpy(code + pos, buf, (size_t)di.len);
            pos += di.len;
        }
    }


    DWORD64 sentinel_off = pos;
    code[pos++] = 0xC3;
    while (pos < cap && pos < sentinel_off + 32) code[pos++] = 0xCC;


    for (int i = 0; i < fix_n; i++) {
        DWORD64 target_off = (DWORD64)-1;
        if (fix[i].kind == 2) {
            target_off = sentinel_off;
        } else if (fix[i].kind == 4) {
            if (fix[i].tb >= 0 && fix[i].tb < block_count)
                target_off = blocks[fix[i].tb].emit_off;
            else
                target_off = (DWORD64)-1;
        } else {
            for (int b = 0; b < block_count; b++) {
                if (blocks[b].orig_addr == fix[i].target_addr) {
                    target_off = blocks[b].emit_off;
                    break;
                }
            }
            if (target_off == (DWORD64)-1 && fix[i].kind == 3 &&
                fix[i].tb >= 0 && fix[i].tb < block_count) {


                for (DWORD64 s = blocks[fix[i].tb].seq_from;
                     s <= blocks[fix[i].tb].seq_to && s < r->insn_count; s++) {
                    if (r->insns[s].addr == fix[i].target_addr) {
                        for (int b = 0; b < block_count; b++) {
                            if (b != fix[i].tb) continue;
                            if (s >= blocks[b].seq_from && s <= blocks[b].seq_to) {
                                if (getenv("VMR_DEBUG2")) {
                                    printf("[dbg-walk] fix at=%llx found s=%llu "
                                           "addr=%llx block=%d emit=%llx "
                                           "seq_from=%llu first=%llx\n",
                                           (unsigned long long)fix[i].at,
                                           (unsigned long long)s,
                                           (unsigned long long)r->insns[s].addr,
                                           b, (unsigned long long)blocks[b].emit_off,
                                           (unsigned long long)blocks[b].seq_from,
                                           (unsigned long long)r->insns[blocks[b].seq_from].addr);
                                    for (DWORD64 k = blocks[b].seq_from;
                                         k <= s && k < r->insn_count; k++) {
                                        VdecInsn dd2;
                                        memset(&dd2, 0, sizeof(dd2));
                                        int ok2 = vdec_decode_ex(r->insns[k].bytes,
                                                                r->insns[k].len, &dd2, 0);
                                        printf("   k=%llu addr=%llx len=%u dec=%d cls=%d cond=%d\n",
                                               (unsigned long long)k,
                                               (unsigned long long)r->insns[k].addr,
                                               r->insns[k].len, ok2, dd2.op_class,
                                               dd2.is_conditional);
                                    }
                                }

                                DWORD64 off = blocks[b].emit_off;
                                for (DWORD64 k = blocks[b].seq_from; k < s; k++) {
                                    VdecInsn dd;
                                    memset(&dd, 0, sizeof(dd));
                                    vdec_decode_ex(r->insns[k].bytes,
                                                   r->insns[k].len, &dd, 0);
                                    if (dd.op_class == VDEC_OP_JMP && dd.is_indirect) off += 5;
                                    else if (dd.op_class == VDEC_OP_RET) off += 5;
                                    else if (dd.op_class == VDEC_OP_CALL && dd.is_indirect) off += 14;
                                    else if (dd.is_conditional) off += 6;
                                    else off += dd.len;
                                }
                                target_off = off;
                                break;
                            }
                        }
                        break;
                    }
                }
            }
        }
        if (getenv("VMR_DEBUG") && fix[i].kind == 3)
            printf("[dbg-fix3] at=%llx tgt_addr=%llx -> off=%llx rel=%lld\n",
                   (unsigned long long)fix[i].at,
                   (unsigned long long)fix[i].target_addr,
                   (unsigned long long)target_off,
                   target_off == (DWORD64)-1 ? -1 :
                   (long long)((int64_t)target_off - (int64_t)(fix[i].at + 4)));
        if (target_off == (DWORD64)-1) continue;
        int64_t rel = (int64_t)target_off - (int64_t)(fix[i].at + 4);
        DWORD u = (DWORD)((DWORD64)rel & 0xFFFFFFFF);
        code[fix[i].at] = (BYTE)(u & 0xFF);
        code[fix[i].at + 1] = (BYTE)((u >> 8) & 0xFF);
        code[fix[i].at + 2] = (BYTE)((u >> 16) & 0xFF);
        code[fix[i].at + 3] = (BYTE)((u >> 24) & 0xFF);
    }

    out->code = code;
    out->code_size = sentinel_off + 32;
    out->entry_offset = blocks[0].emit_off;
    out->block_count = 0;
    for (int b = 0; b < block_count && out->block_count < 8192; b++) {
        out->blocks[out->block_count].trace_seq = blocks[b].seq_from;
        out->blocks[out->block_count].orig_addr = blocks[b].orig_addr;
        out->blocks[out->block_count].new_off = blocks[b].emit_off;
        for (int g = 0; g < 16; g++)
            out->blocks[out->block_count].orig_entry_regs[g] =
                blocks[b].entry_regs[g];
        out->block_count++;
    }


    out->ok = 1;
    return 1;
}

int vmr_write_bin(const VmRecompile *rc, const char *path)
{
    if (!rc || !rc->ok) return 0;
    FILE *f = fopen(path, "wb");
    if (!f) return 0;
    fwrite(rc->code, 1, (size_t)rc->code_size, f);
    fclose(f);
    return 1;
}

void vmr_free(VmRecompile *rc)
{
    if (!rc) return;
    free(rc->code);
    rc->code = NULL;
    rc->ok = 0;
}

#ifdef VMP_UNICORN



typedef struct {
    DWORD64 watch_off;
    DWORD64 regs[16];
    unsigned int eflags;
    int have;
} DiffPoint;

typedef struct {
    uc_engine *uc;
    DiffPoint *pts;
    int pts_n;
    int hits;
    int reg_match, flag_match;
    int compared;
    char detail[8192][112];
    unsigned char state[8192];
} DiffCtx;

static void diff_hook_code(uc_engine *uc, DWORD64 address, uint32_t size, void *ud)
{
    DiffCtx *ctx = (DiffCtx *)ud;
    (void)size;
    for (int i = ctx->hits; i < ctx->pts_n; i++) {
        if (ctx->pts[i].have && ctx->pts[i].watch_off == address) {

            static const int rg[16] = {
                UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RBX,
                UC_X86_REG_RSP, UC_X86_REG_RBP, UC_X86_REG_RSI, UC_X86_REG_RDI,
                UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_R10, UC_X86_REG_R11,
                UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15
            };
            DWORD64 regs[16];
            for (int g = 0; g < 16; g++) uc_reg_read(uc, rg[g], &regs[g]);
            unsigned int ef = 0;
            uc_reg_read(uc, UC_X86_REG_EFLAGS, &ef);
            int ok = 1, fok = 1;
            char bad[128];
            bad[0] = 0;
            for (int g = 0; g < 16; g++) {
                if ((DWORD64)regs[g] != ctx->pts[i].regs[g]) {
                    ok = 0;
                    int len = (int)strlen(bad);
                    snprintf(bad + len, sizeof(bad) - len, "%s%s=%llX/%llX",
                             len ? " " : "", vdec_reg_name(g),
                             (unsigned long long)regs[g],
                             (unsigned long long)ctx->pts[i].regs[g]);
                }
            }
            if (ef != ctx->pts[i].eflags) fok = 0;
            ctx->compared++;
            if (ok) ctx->reg_match++;
            if (fok) ctx->flag_match++;
            ctx->state[i] = (ok && fok) ? 1 : 3;
            snprintf(ctx->detail[i], sizeof(ctx->detail[i]),
                     "block %d: regs %s eflags %s (orig %08X vs %08X)%s",
                     i, ok ? "match" : "MISMATCH",
                     fok ? "match" : "MISMATCH",
                     ctx->pts[i].eflags, ef,
                     ok ? "" : bad);
            ctx->hits = i + 1;
            break;
        }
        if (!ctx->pts[i].have) break;
    }
}

int vmr_step_diff(VmRecorder *r, VmModel *m, VmRecompile *rc,
                  const char *pe_path, const char *out_json)
{
    if (!rc || !rc->ok) return 0;
    VmpEmulator *e = vmp_emu_create(pe_path, 10000000);
    if (!e) return 0;
    uc_engine *uc = (uc_engine *)vmp_emu_uc_handle(e);
    if (!uc) { vmp_emu_destroy(e); return 0; }

    const DWORD64 RC_BASE = 0x20000000ULL;
    DWORD64 map_sz = ((rc->code_size + 0xFFFF) & ~0xFFFFULL) + 0x10000;
    if (uc_mem_map(uc, RC_BASE, map_sz, UC_PROT_ALL) != UC_ERR_OK ||
        uc_mem_write(uc, RC_BASE, rc->code, (size_t)rc->code_size) != UC_ERR_OK) {
        vmp_emu_destroy(e);
        return 0;
    }



    DiffPoint pts[8192];
    int pts_n = 0;
    static int ev[8192];
    int ev_n = 0;
    for (DWORD64 i = 0; i < r->ctrl_count && ev_n < 8192; i++) {
        VmTrCtrl *c = &r->ctrl[i];
        if (c->kind != VMTR_CTRL_JMP_IND || !c->has_next) continue;
        ev[ev_n++] = (int)i;
    }



    for (int b = 0; b + 1 < rc->block_count && b < ev_n && pts_n < 8192; b++) {
        DWORD64 off = rc->blocks[b].new_off;
        DWORD64 sfrom = rc->blocks[b].trace_seq;
        DWORD64 sto = r->ctrl[ev[b]].seq;
        for (DWORD64 s = sfrom; s < sto && s < r->insn_count; s++) {
            VdecInsn dd;
            memset(&dd, 0, sizeof(dd));
            if (!vdec_decode_ex(r->insns[s].bytes, r->insns[s].len, &dd, 0)) break;
            if (dd.op_class == VDEC_OP_JMP && dd.is_indirect) off += 5;
            else if (dd.op_class == VDEC_OP_RET) off += 5;
            else if (dd.op_class == VDEC_OP_CALL && dd.is_indirect) off += 14;
            else if (dd.is_conditional) off += 6;
            else off += dd.len;
        }
        pts[pts_n].watch_off = RC_BASE + off;
        VmTrCtrl *d = &r->ctrl[ev[b]];
        for (int g = 0; g < 16; g++) pts[pts_n].regs[g] = d->regs[g];
        pts[pts_n].eflags = d->eflags;
        pts[pts_n].have = 1;
        pts_n++;
    }

    DiffCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.uc = uc;
    ctx.pts = pts;
    ctx.pts_n = pts_n;

    uc_hook hh;
    uc_hook_add(uc, &hh, UC_HOOK_CODE, diff_hook_code, &ctx, 1, 0);



    DWORD64 regs[17];
    DWORD64 iregs[16];
    if (!vmp_emu_get_regs_intel(e, iregs)) { vmp_emu_destroy(e); return 0; }
    for (int g = 0; g < 16; g++)
        iregs[g] = rc->blocks[0].orig_entry_regs[g];
    iregs[4] -= 8;
    if (!vmp_emu_set_regs_intel(e, iregs)) { vmp_emu_destroy(e); return 0; }
    if (!vmp_emu_regs(e, regs)) { vmp_emu_destroy(e); return 0; }
    DWORD64 ret_slot = regs[4];
    BYTE ret8[8];
    DWORD64 junk_ret = RC_BASE + rc->code_size - 1;
    for (int i = 0; i < 8; i++) ret8[i] = (BYTE)((junk_ret >> (8 * i)) & 0xFF);
    uc_mem_write(uc, ret_slot, ret8, 8);
    regs[16] = RC_BASE + rc->entry_offset;
    uc_reg_write(uc, UC_X86_REG_RIP, &regs[16]);

    uc_err err = uc_emu_start(uc, regs[16], RC_BASE + rc->code_size, 0, 4000000);
    (void)err;

    vmp_emu_regs(e, regs);

    int pass = (pts_n > 0 && ctx.compared >= pts_n - 1 &&
                ctx.reg_match == ctx.compared &&
                ctx.flag_match == ctx.compared);

    FILE *f = fopen(out_json, "w");
    if (f) {
        fprintf(f, "{\n");
        fprintf(f, "  \"blocks_compared\": %d,\n", ctx.compared);
        fprintf(f, "  \"points_expected\": %d,\n", pts_n);
        fprintf(f, "  \"register_matches\": %d,\n", ctx.reg_match);
        fprintf(f, "  \"eflag_matches\": %d,\n", ctx.flag_match);
        fprintf(f, "  \"dispatch_eliminated\": %d,\n", rc->dispatch_eliminated);
        fprintf(f, "  \"riprel_fixups\": %d,\n", rc->riprel_fixups);
        fprintf(f, "  \"external_refs\": [");
        for (int i = 0; i < rc->external_ref_count; i++)
            fprintf(f, "%s\"0x%llX\"", i ? ", " : "",
                    (unsigned long long)rc->external_refs[i]);
        fprintf(f, "],\n");
        fprintf(f, "  \"final_rip\": \"0x%llX\",\n",
                (unsigned long long)regs[16]);
        fprintf(f, "  \"per_block\": [\n");
        for (int b = 0; b < pts_n; b++) {
            fprintf(f, "    {\"block\": %d, \"state\": \"%s\", \"detail\": \"",
                    b, ctx.state[b] == 1 ? "match" : "mismatch");
            vj_escape(f, ctx.detail[b]);
            fprintf(f, "\"}%s\n", (b + 1 < pts_n) ? "," : "");
        }
        fprintf(f, "  ],\n");
        fprintf(f, "  \"verdict\": \"%s\"\n",
                pass ? "step-by-step identical" : "mismatches present");
        fprintf(f, "}\n");
        fclose(f);
    }

    vmp_emu_destroy(e);
    return pass;
}



#ifndef _WIN32

static jmp_buf g_native_jmp_g;
static volatile DWORD64 g_native_pc_g;
static volatile DWORD64 g_native_fault_g;

static void native_crash_handler(int sig, siginfo_t *si, void *uc)
{
    ucontext_t *ctx = (ucontext_t *)uc;
    g_native_pc_g = (DWORD64)ctx->uc_mcontext.gregs[REG_RIP];
    g_native_fault_g = (DWORD64)si->si_addr;
    fprintf(stderr, "[native] caught sig %d pc=%llx fault=%llx\n", sig,
            (unsigned long long)g_native_pc_g,
            (unsigned long long)g_native_fault_g);
    longjmp(g_native_jmp_g, 1);
}

int vmr_native_exec(VmRecompile *rc, const char *pe_path, VmModel *m,
                    const char *out_json)
{
    (void)m;
    if (!rc || !rc->ok) return 0;
    static char g_altstack[64 * 1024];
    static stack_t g_stk;
    memset(&g_stk, 0, sizeof(g_stk));
    g_stk.ss_sp = g_altstack;
    g_stk.ss_size = sizeof(g_altstack);
    g_stk.ss_flags = 0;
    sigaltstack(&g_stk, NULL);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = native_crash_handler;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGBUS, &sa, NULL);
    sigaction(SIGILL, &sa, NULL);
    sigaction(SIGFPE, &sa, NULL);
    VmpImage img;
    if (!vmp_image_load(&img, pe_path)) return 0;

    const DWORD64 IB = img.image_base;
    size_t map_sz = (img.size_of_image + 0xFFFFFULL) & ~0xFFFFFULL;
    if (getenv("VMR_DEBUG3")) printf("[native] mapping image at %llx size %zx\n", (unsigned long long)IB, map_sz);
    void *imgp = mmap((void *)(uintptr_t)IB, map_sz,
                      PROT_READ | PROT_WRITE | PROT_EXEC,
                      MAP_PRIVATE | MAP_ANON | MAP_FIXED_NOREPLACE, -1, 0);
    if (imgp != (void *)(uintptr_t)IB) {
        vmp_image_free(&img);
        return 0;
    }
    memcpy(imgp, img.data, img.size_of_headers < img.size ? img.size_of_headers : img.size);
    for (int i = 0; i < img.sec_count; i++) {
        VmpSection *s = &img.secs[i];
        if (s->raw_size == 0 || s->raw_ptr >= img.size) continue;
        size_t n = s->raw_size;
        if ((size_t)s->raw_ptr + n > img.size) n = img.size - s->raw_ptr;
        memcpy((BYTE *)imgp + s->rva, img.data + s->raw_ptr, n);
    }

    size_t code_sz = (rc->code_size + 0xFFFFFULL) & ~0xFFFFFULL;
    BYTE *codep = (BYTE *)mmap(NULL, code_sz,
                              PROT_READ | PROT_WRITE | PROT_EXEC,
                              MAP_PRIVATE | MAP_ANON, -1, 0);
    if (codep == MAP_FAILED) { vmp_image_free(&img); return 0; }
    memcpy(codep, rc->code, (size_t)rc->code_size);

    size_t stk_sz = 0x200000;
    BYTE *stk = (BYTE *)mmap(NULL, stk_sz, PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANON, -1, 0);
    if (stk == MAP_FAILED) { vmp_image_free(&img); return 0; }








    DWORD64 data_off = rc->code_size + 4096;
    if (data_off + 4096 > code_sz) data_off = code_sz - 4096;
    BYTE *data = codep + data_off;

    DWORD64 saved_slot = data_off + 8;

    DWORD64 new_rsp = (DWORD64)(uintptr_t)(stk + stk_sz - 0x20000);
    *(DWORD64 *)(data + 0) = new_rsp;
    *(DWORD64 *)(data + 8) = 0;
    for (int g = 0; g < 16; g++)
        *(DWORD64 *)(data + 16 + 8 * g) = rc->blocks[0].orig_entry_regs[g];

    *(DWORD64 *)(uintptr_t)new_rsp = (DWORD64)(uintptr_t)codep + rc->code_size - 32;


    DWORD64 stub_off = (rc->code_size + 63) & ~63ULL;
    if (stub_off + 512 > code_sz) stub_off = code_sz - 512;
    BYTE *sb = codep + stub_off;
    int p = 0;

    sb[p++] = 0x48; sb[p++] = 0x89; sb[p++] = 0x25;
    { int64_t rel = (int64_t)(stub_off + 0) + saved_slot - (stub_off + p + 4) ;

      rel = (int64_t)(data_off + 8) - (int64_t)(stub_off + p + 4);
      for (int i = 0; i < 4; i++) sb[p++] = (BYTE)(((DWORD64)rel >> (8 * i)) & 0xFF); }

    sb[p++] = 0x48; sb[p++] = 0x8B; sb[p++] = 0x25;
    { int64_t rel = (int64_t)(data_off + 0) - (int64_t)(stub_off + p + 4);
      for (int i = 0; i < 4; i++) sb[p++] = (BYTE)(((DWORD64)rel >> (8 * i)) & 0xFF); }

    for (int g = 0; g < 16; g++) {
        if (g == 4) continue;
        sb[p++] = (g >= 8) ? 0x4C : 0x48;
        sb[p++] = 0x8B;
        sb[p++] = (BYTE)(0x05 | ((g & 7) << 3));
        int64_t rel = (int64_t)(data_off + 16 + 8 * g) - (int64_t)(stub_off + p + 4);
        for (int i = 0; i < 4; i++) sb[p++] = (BYTE)(((DWORD64)rel >> (8 * i)) & 0xFF);
    }

    sb[p++] = 0xE9;
    { int64_t rel = (int64_t)rc->entry_offset - (int64_t)(stub_off + p + 4);
      for (int i = 0; i < 4; i++) sb[p++] = (BYTE)(((DWORD64)rel >> (8 * i)) & 0xFF); }






    DWORD64 sentinel_off = rc->code_size - 32;
    if (rc->code[sentinel_off] == 0xC3) {
        int q = (int)sentinel_off;

        codep[q++] = 0x48; codep[q++] = 0x8B; codep[q++] = 0x25;
        int64_t rel = (int64_t)(data_off + 8) -
                      (int64_t)(sentinel_off + 7);
        for (int i = 0; i < 4; i++)
            codep[q++] = (BYTE)(((DWORD64)rel >> (8 * i)) & 0xFF);
        codep[q++] = 0xC3;
    }



    g_native_pc_g = 0;
    int ran = 0;
    if (getenv("VMR_DEBUG3")) {
        printf("[native] entering blob: codep=%llx stub_off=%llx entry_off=%llx "
               "sentinel=%llx\n",
               (unsigned long long)(uintptr_t)codep,
               (unsigned long long)stub_off,
               (unsigned long long)rc->entry_offset,
               (unsigned long long)(rc->code_size - 32));
        printf("[native] stub bytes:");
        for (int i = 0; i < 40; i++)
            printf(" %02x", codep[stub_off + i]);
        printf("\n[native] data: new_rsp=%llx saved=%llx "
               "sentinel@%llx bytes:",
               (unsigned long long)*(DWORD64 *)(data + 0),
               (unsigned long long)*(DWORD64 *)(data + 8),
               (unsigned long long)(rc->code_size - 32));
        for (int i = 0; i < 10; i++)
            printf(" %02x", codep[rc->code_size - 32 + i]);
        printf("\n");
    }
    if (setjmp(g_native_jmp_g) == 0) {
        ((void (*)(void))(void *)(uintptr_t)((BYTE *)codep + stub_off))();
        ran = 1;
    }




    DWORD64 out_val = 0;
    if (ran) {

        BYTE *obsp = (BYTE *)imgp + 0x11800;
        out_val = *(DWORD64 *)(void *)obsp;
    }
    FILE *f = fopen(out_json, "w");
    if (f) {
        fprintf(f, "{\n");
        fprintf(f, "  \"natively_executed\": %s,\n", ran ? "true" : "false");
        fprintf(f, "  \"crash_pc\": \"0x%llX\",\n",
                (unsigned long long)g_native_pc_g);
        fprintf(f, "  \"crash_fault_addr\": \"0x%llX\",\n",
                (unsigned long long)g_native_fault_g);
        fprintf(f, "  \"code_delta\": \"0x%llX\",\n",
                (unsigned long long)((g_native_pc_g
                    ? g_native_pc_g : (DWORD64)(uintptr_t)codep)
                    - (DWORD64)(uintptr_t)codep));
        fprintf(f, "  \"image_base\": \"0x%llX\",\n", (unsigned long long)IB);
        fprintf(f, "  \"code_addr\": \"0x%llX\",\n",
                (unsigned long long)(uintptr_t)codep);
        fprintf(f, "  \"stub_off\": \"%llX\",\n", (unsigned long long)stub_off);
        fprintf(f, "  \"output_value\": \"0x%llX\",\n",
                (unsigned long long)out_val);
        fprintf(f, "  \"returned_cleanly\": %s\n",
                ran ? "true" : "false");
        fprintf(f, "}\n");
        fclose(f);
    }

    munmap(codep, code_sz);
    munmap(stk, stk_sz);
    munmap(imgp, map_sz);
    vmp_image_free(&img);
    return ran;
}

#else

int vmr_native_exec(VmRecompile *rc, const char *pe_path, VmModel *m,
                    const char *out_json)
{
    (void)rc; (void)pe_path; (void)m; (void)out_json;
    return 0;
}

#endif

#else

int vmr_step_diff(VmRecorder *r, VmModel *m, VmRecompile *rc,
                  const char *pe_path, const char *out_json)
{
    (void)r; (void)m; (void)rc; (void)pe_path; (void)out_json;
    return 0;
}

int vmr_native_exec(VmRecompile *rc, const char *pe_path, VmModel *m,
                    const char *out_json)
{
    (void)rc; (void)pe_path; (void)m; (void)out_json;
    return 0;
}

#endif
