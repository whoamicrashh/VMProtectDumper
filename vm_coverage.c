/* ---------------------------------------------------------------------------
 * vm_coverage.c — P2.6: .text VM-entry coverage for stack-carried (poly) VMs.
 *
 * The real ultra build virtualizes hundreds of separate functions: a static
 * decode scan of the decrypted .text finds every call site whose target lands
 * in a VM buffer section (outside .text). Each unique target is a VM entry
 * with its own register-file state; the devirt flow emulates every entry from
 * the same live snapshot and environment as the linear baseline, decodes its
 * chain with the same VM-stack model, and step-validates the listing.
 * ------------------------------------------------------------------------- */

#include "vm_devirt.h"
#include "smtengine.h"
#include <stdlib.h>
#include <string.h>

#define VMCOV_MAX_TARGETS 1024

/* static decode scan of .text: call/jmp rel32 sites whose target lands in an
   executable section other than .text (the VM buffers, e.g. .n!J / .~u>) */
int vmcov_scan_text(VmpEmulator *e, DWORD64 *out_rvas, int *out_sites,
                    int max, int *out_jmp_tails)
{
    if (!e || !out_rvas || !out_sites || max <= 0) return 0;
    if (out_jmp_tails) *out_jmp_tails = 0;
    memset(out_rvas, 0, sizeof(DWORD64) * (size_t)max);
    memset(out_sites, 0, sizeof(int) * (size_t)max);

    VmpImage *img = &e->img;
    if (!img->sec_count) return 0;

    int text_i = -1;
    for (int s = 0; s < img->sec_count; s++)
        if (!strcmp(img->secs[s].name, ".text")) { text_i = s; break; }
    if (text_i < 0) {
        /* fall back: largest executable section */
        DWORD best = 0;
        for (int s = 0; s < img->sec_count; s++)
            if ((img->secs[s].characteristics & 0x20000000) &&
                img->secs[s].vsize > best) {
                best = img->secs[s].vsize;
                text_i = s;
            }
    }
    if (text_i < 0) return 0;

    DWORD text_rva = img->secs[text_i].rva;
    DWORD text_sz = img->secs[text_i].vsize;
    BYTE *buf = (BYTE *)malloc(text_sz ? text_sz : 1);
    if (!buf) return 0;
    if (!vmp_emu_read_mem(e, img->image_base + text_rva, buf, text_sz)) {
        free(buf);
        return 0;
    }

    /* executable VM-buffer sections (targets) */
    struct { DWORD rva, end; } vmsec[16];
    int vmsec_n = 0;
    for (int s = 0; s < img->sec_count && vmsec_n < 16; s++) {
        if (s == text_i) continue;
        if (!(img->secs[s].characteristics & 0x20000000)) continue;
        vmsec[vmsec_n].rva = img->secs[s].rva;
        vmsec[vmsec_n].end = img->secs[s].rva + img->secs[s].vsize;
        vmsec_n++;
    }
    if (!vmsec_n) { free(buf); return 0; }

    int targets_n = 0;
    DWORD64 t_rva[VMCOV_MAX_TARGETS];
    int t_sites[VMCOV_MAX_TARGETS];

    DWORD off = 0;
    while (off + 5 < text_sz) {
        VdecInsn di;
        memset(&di, 0, sizeof(di));
        BYTE window[16];
        DWORD avail = text_sz - off;
        if (avail > 15) avail = 15;
        memcpy(window, buf + off, avail);
        if (!vdec_decode(window, (int)avail, &di) || di.len <= 0) {
            off++;
            continue;
        }
        int is_call = (di.insn == VDEC_INS_CALL_);
        int is_jmp = (di.insn == VDEC_INS_JMP_);
        if ((is_call || is_jmp) && !di.is_indirect &&
            di.op_count >= 1 && di.ops[0].type == VDEC_T_IMM) {
            DWORD64 tgt_rva = (DWORD64)text_rva + off + (DWORD64)di.len +
                              (DWORD64)(int64_t)(int32_t)(DWORD)di.ops[0].imm;
            int in_vm = 0;
            for (int s = 0; s < vmsec_n; s++)
                if (tgt_rva >= vmsec[s].rva && tgt_rva < vmsec[s].end) {
                    in_vm = 1;
                    break;
                }
            if (in_vm) {
                if (is_jmp) {
                    if (out_jmp_tails) (*out_jmp_tails)++;
                } else {
                    int f = -1;
                    for (int t = 0; t < targets_n; t++)
                        if (t_rva[t] == tgt_rva) { f = t; break; }
                    if (f < 0 && targets_n < VMCOV_MAX_TARGETS) {
                        f = targets_n++;
                        t_rva[f] = tgt_rva;
                        t_sites[f] = 0;
                    }
                    if (f >= 0) t_sites[f]++;
                }
            }
        }
        off += di.len;
    }
    free(buf);

    /* sort targets by RVA for a stable, readable report */
    for (int i = 0; i < targets_n; i++)
        for (int j = i + 1; j < targets_n; j++)
            if (t_rva[j] < t_rva[i]) {
                DWORD64 tr = t_rva[i]; t_rva[i] = t_rva[j]; t_rva[j] = tr;
                int ts = t_sites[i]; t_sites[i] = t_sites[j]; t_sites[j] = ts;
            }
    int n = targets_n < max ? targets_n : max;
    for (int i = 0; i < n; i++) {
        out_rvas[i] = t_rva[i];
        out_sites[i] = t_sites[i];
    }
    return n;
}

int vmcov_write_json(const VmEntryResult *rs, int n,
                     const VmCoverageSummary *s, const char *path)
{
    if (!path) return 0;
    FILE *f = fopen(path, "w");
    if (!f) return 0;
    fprintf(f, "{\n");
    if (s) {
        fprintf(f, "  \"scan\": {\n");
        fprintf(f, "    \"text_call_sites\": %d,\n", s->call_sites);
        fprintf(f, "    \"unique_targets\": %d,\n", s->unique_targets);
        fprintf(f, "    \"jmp_tails\": %d\n", s->jmp_tails);
        fprintf(f, "  },\n");
        fprintf(f, "  \"ran\": %d,\n", s->ran);
        fprintf(f, "  \"ran_ok\": %d,\n", s->ran_ok);
        fprintf(f, "  \"ran_fail\": %d,\n", s->ran_fail);
        fprintf(f, "  \"reused_chains\": %d,\n", s->reused);
        fprintf(f, "  \"no_chain\": %d,\n", s->no_chain);
        fprintf(f, "  \"listed\": %d,\n", s->listed);
        fprintf(f, "  \"validated\": %d,\n", s->validated);
        fprintf(f, "  \"states_compared\": %llu,\n",
                (unsigned long long)s->states_compared);
        fprintf(f, "  \"mismatches\": %llu,\n",
                (unsigned long long)s->mismatches);
        if (s->error[0]) {
            fprintf(f, "  \"error\": \"");
            vj_escape(f, s->error);
            fprintf(f, "\",\n");
        } else {
            fprintf(f, "  \"error\": null,\n");
        }
    }
    fprintf(f, "  \"entries\": [\n");
    for (int i = 0; i < n; i++) {
        const VmEntryResult *r = &rs[i];
        fprintf(f,
                "    {\"entry_rva\": \"0x%llX\", \"call_sites\": %d, "
                "\"ran\": %s, \"reused\": %s, \"instances\": %llu, "
                "\"handlers\": %d, \"segments\": %d, \"ops\": %d, "
                "\"listed\": %d, \"validated\": %s, "
                "\"states_compared\": %llu, \"mismatches\": %llu",
                (unsigned long long)r->entry_rva, r->call_sites,
                r->ran ? "true" : "false", r->reused ? "true" : "false",
                (unsigned long long)r->instances, r->handlers,
                r->segments, r->ops, r->listed,
                r->validated ? "true" : "false",
                (unsigned long long)r->states_compared,
                (unsigned long long)r->mismatches);
        if (r->error[0]) {
            fprintf(f, ", \"error\": \"");
            vj_escape(f, r->error);
            fprintf(f, "\"");
        }
        fprintf(f, "}%s\n", (i + 1 < n) ? "," : "");
    }
    fprintf(f, "  ]\n");
    fprintf(f, "}\n");
    fclose(f);
    return 1;
}
