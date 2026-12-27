













#include "vm_devirt.h"

int vmh_extract(VmRecorder *r, VmModel *m, VmHandlerStats *out)
{
    memset(out, 0, sizeof(*out));
    if (!r || !m || !m->found) return 0;





    int keep[8192], keep_n = 0;
    for (DWORD64 i = 0; i < r->ctrl_count && keep_n < 8192; i++) {
        VmTrCtrl *c = &r->ctrl[i];
        if (c->kind != VMTR_CTRL_JMP_IND || !c->has_next) continue;
        keep[keep_n++] = (int)i;
    }
    if (keep_n < 2) return 0;




    int have_exit = 0;
    DWORD64 exit_ret_seq = 0;
    for (DWORD64 i = keep[keep_n - 1]; i < r->ctrl_count; i++) {
        VmTrCtrl *c = &r->ctrl[i];
        if (c->kind == VMTR_CTRL_RET && c->has_next) {
            exit_ret_seq = c->seq;
            have_exit = 1;
            break;
        }
    }

    DWORD64 write_cursor = 0;
    VmHandlerExec *exec = (VmHandlerExec *)calloc((size_t)keep_n + 2,
                                                  sizeof(VmHandlerExec));
    if (!exec) return 0;

    for (int i = 0; i < keep_n - 1; i++) {
        VmTrCtrl *d0 = &r->ctrl[keep[i]];
        VmTrCtrl *d1 = &r->ctrl[keep[i + 1]];
        if (d1->seq <= d0->seq) continue;


        while (write_cursor < r->write_count &&
               r->writes[write_cursor].seq <= d0->seq)
            write_cursor++;
        DWORD64 first_wr = write_cursor;
        while (write_cursor < r->write_count &&
               r->writes[write_cursor].seq < d1->seq)
            write_cursor++;

        VmHandlerExec *x = &exec[out->count];
        x->handler_rva = d0->next_addr;
        x->vip_in = (m->vip_reg >= 0 && m->vip_reg < 16) ? d0->regs[m->vip_reg] : 0;
        x->vip_out = (m->vip_reg >= 0 && m->vip_reg < 16) ? d1->regs[m->vip_reg] : 0;
        x->vsp_in = m->vsp_reg >= 0 ? d0->regs[m->vsp_reg] : 0;
        x->vsp_out = m->vsp_reg >= 0 ? d1->regs[m->vsp_reg] : 0;
        for (int g = 0; g < 16; g++) {
            x->entry_regs[g] = d0->regs[g];
            x->exit_regs[g] = d1->regs[g];
        }
        x->entry_eflags = d0->eflags;
        x->exit_eflags = d1->eflags;
        x->write_idx_first = first_wr;
        x->write_idx_last = write_cursor;
        x->insn_first = (int)(d0->seq + 1);
        x->insn_count = (int)(d1->seq - d0->seq);

        out->count++;
        if (out->count >= VMH_MAX_INSTANCES) {
            out->truncated = 1;
            break;
        }
    }

    if (getenv("VMH_DEBUG"))
        printf("[vmh] keep_n=%d have_exit=%d exit_ret=%llu count=%llu\n",
               keep_n, have_exit, (unsigned long long)exit_ret_seq,
               (unsigned long long)out->count);
    if (have_exit && out->count < VMH_MAX_INSTANCES - 1) {
        VmTrCtrl *d0 = &r->ctrl[keep[keep_n - 1]];
        if (getenv("VMH_DEBUG"))
            printf("[vmh] exit d0=%llu rva=%llx ret=%llu\n",
                   (unsigned long long)d0->seq,
                   (unsigned long long)d0->next_addr,
                   (unsigned long long)exit_ret_seq);
        if (exit_ret_seq > d0->seq) {
            while (write_cursor < r->write_count &&
                   r->writes[write_cursor].seq <= d0->seq)
                write_cursor++;
            DWORD64 first_wr = write_cursor;
            while (write_cursor < r->write_count &&
                   r->writes[write_cursor].seq < exit_ret_seq)
                write_cursor++;
            VmHandlerExec *x = &exec[out->count];
            x->handler_rva = d0->next_addr;
            x->vip_in = (m->vip_reg >= 0 && m->vip_reg < 16) ? d0->regs[m->vip_reg] : 0;
            x->vip_out = (m->vip_reg >= 0 && m->vip_reg < 16)
                             ? r->ctrl[keep_n - 1].regs[m->vip_reg] : 0;
            x->vsp_in = m->vsp_reg >= 0 ? d0->regs[m->vsp_reg] : 0;
            x->vsp_out = x->vsp_in;
            for (int g = 0; g < 16; g++) {
                x->entry_regs[g] = d0->regs[g];
                x->exit_regs[g] = r->ctrl[keep_n - 1].regs[g];
            }
            x->entry_eflags = d0->eflags;
            x->exit_eflags = r->ctrl[keep_n - 1].eflags;
            x->write_idx_first = first_wr;
            x->write_idx_last = write_cursor;
            x->insn_first = (int)(d0->seq + 1);
            x->insn_count = (int)(exit_ret_seq - d0->seq);
            out->count++;
        }
    }


    for (DWORD64 i = 0; i < out->count; i++) {
        VmHandlerExec *x = &exec[i];
        int f = -1;
        for (int k = 0; k < out->agg_count; k++)
            if (out->agg[k].handler_rva == x->handler_rva) { f = k; break; }
        if (f < 0 && out->agg_count < 256) {
            f = out->agg_count++;
            out->agg[f].handler_rva = x->handler_rva;
            out->agg[f].instances = 0;
            out->agg[f].consistent = 1;
            out->agg[f].vip_delta_mode = (int64_t)(x->vip_out - x->vip_in);
            out->agg[f].vsp_delta_mode = (int64_t)(x->vsp_out - x->vsp_in);
            out->agg[f].writes_mode =
                (int)(x->write_idx_last - x->write_idx_first);
        }
        if (f < 0) continue;
        out->agg[f].instances++;
        int64_t vd = (int64_t)(x->vip_out - x->vip_in);
        int64_t sd = (int64_t)(x->vsp_out - x->vsp_in);
        int wc = (int)(x->write_idx_last - x->write_idx_first);
        if (vd != out->agg[f].vip_delta_mode || sd != out->agg[f].vsp_delta_mode ||
            wc != out->agg[f].writes_mode)
            out->agg[f].consistent = 0;
    }


    for (int k = 0; k < out->agg_count; k++) {
        int64_t sd = out->agg[k].vsp_delta_mode;
        int wc = out->agg[k].writes_mode;
        int64_t vd = out->agg[k].vip_delta_mode;
        if (wc == 1 && sd == -8) snprintf(out->agg[k].pattern_hint, 32, "vpush");
        else if (wc == 1 && sd == 8) snprintf(out->agg[k].pattern_hint, 32, "vpop/store");
        else if (wc == 0 && sd == 0 && vd > 1)
            snprintf(out->agg[k].pattern_hint, 32, "branch");
        else if (wc == 0 && sd == 0)
            snprintf(out->agg[k].pattern_hint, 32, "reg-op");
        else snprintf(out->agg[k].pattern_hint, 32, "stack-op");
    }

    out->exec = exec;
    return 1;
}

int vmh_write_json(VmRecorder *r, VmModel *m, VmHandlerStats *h, const char *path)
{
    FILE *f = fopen(path, "w");
    if (!f) return 0;
    fprintf(f, "{\n");
    if (!m || !m->found || !h || !h->count) {
        fprintf(f, "  \"found\": false,\n");
        fprintf(f, "  \"reason\": \"%s\"\n",
                (!m || !m->found) ? (m ? m->reason : "no model") : "no handler instances");
        fprintf(f, "}\n");
        fclose(f);
        return 1;
    }
    DWORD64 extracted = h->count;
    fprintf(f, "  \"found\": true,\n");
    fprintf(f, "  \"handler_instances\": %llu,\n", (unsigned long long)extracted);
    fprintf(f, "  \"truncated\": %s,\n", h->truncated ? "true" : "false");
    fprintf(f, "  \"unique_handlers\": %d,\n", h->agg_count);
    fprintf(f, "  \"instances\": [\n");
    int written = 0;
    for (DWORD64 i = 0; i < extracted; i++) {
        VmHandlerExec *x = &h->exec[i];
        if (written >= 4096) break;
        fprintf(f,
                "    {\"seq\": %d, \"handler_rva\": \"0x%llX\", "
                "\"vip_in\": \"0x%llX\", \"vip_out\": \"0x%llX\", "
                "\"vsp_in\": \"0x%llX\", \"vsp_out\": \"0x%llX\", "
                "\"insns\": %d, \"writes\": %llu, "
                "\"reg_delta\": [",
                x->insn_first, (unsigned long long)x->handler_rva,
                (unsigned long long)x->vip_in, (unsigned long long)x->vip_out,
                (unsigned long long)x->vsp_in, (unsigned long long)x->vsp_out,
                x->insn_count,
                (unsigned long long)(x->write_idx_last - x->write_idx_first));
        int regd = 0;
        for (int g = 0; g < 16; g++) {
            if (g == m->vip_reg || g == m->vsp_reg) continue;
            if (x->entry_regs[g] != x->exit_regs[g]) {
                if (regd) fprintf(f, ", ");
                fprintf(f, "{\"reg\": \"%s\", \"from\": \"0x%llX\", \"to\": \"0x%llX\"}",
                        vdec_reg_name(g),
                        (unsigned long long)x->entry_regs[g],
                        (unsigned long long)x->exit_regs[g]);
                regd++;
            }
        }
        fprintf(f, "], \"mem_writes\": [");
        int wr = 0;
        for (DWORD64 w = x->write_idx_first; w < x->write_idx_last && wr < 8; w++) {
            if (w >= r->write_count) break;
            VmTrWrite *t = &r->writes[w];
            if (wr) fprintf(f, ", ");
            fprintf(f, "{\"addr\": \"0x%llX\", \"size\": %u, \"value\": \"0x%llX\"%s}",
                    (unsigned long long)t->addr, (unsigned)t->size,
                    (unsigned long long)t->value,
                    t->partial ? ", \"partial\": true" : "");
            wr++;
        }
        fprintf(f, "]}%s\n", (written < 4095 && i + 1 < extracted) ? "," : "");
        written++;
    }
    fprintf(f, "  ],\n");
    fprintf(f, "  \"handlers\": [\n");
    for (int k = 0; k < h->agg_count; k++) {
        fprintf(f,
                "    {\"handler_rva\": \"0x%llX\", \"instances\": %d, "
                "\"consistent\": %s, \"vip_delta\": %lld, \"vsp_delta\": %lld, "
                "\"writes\": %d, \"hint\": \"%s\"}%s\n",
                (unsigned long long)h->agg[k].handler_rva,
                h->agg[k].instances,
                h->agg[k].consistent ? "true" : "false",
                (long long)h->agg[k].vip_delta_mode,
                (long long)h->agg[k].vsp_delta_mode,
                h->agg[k].writes_mode, h->agg[k].pattern_hint,
                (k < h->agg_count - 1) ? "," : "");
    }
    fprintf(f, "  ]\n");
    fprintf(f, "}\n");
    fclose(f);
    return 1;
}
