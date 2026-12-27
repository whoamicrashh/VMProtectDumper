#include "vmpdevirt.h"
#include <sys/stat.h>


static void repair_self_map(BYTE *img, DWORD soi)
{
    DWORD pe_off = *(DWORD *)(img + 0x3C);
    if (pe_off == 0 || pe_off + 264 > soi || img[pe_off] != 'P' || img[pe_off + 1] != 'E')
        return;
    BYTE *pe = img + pe_off;
    DWORD sect_align = *(DWORD *)(pe + 24 + 32);
    if (!sect_align) sect_align = 0x1000;
    *(DWORD *)(pe + 24 + 36) = sect_align;
    WORD ns = *(WORD *)(pe + 6);
    BYTE *st = pe + 24 + *(WORD *)(pe + 20);
    for (int i = 0; i < ns; i++) {
        BYTE *s = st + i * 40;
        DWORD vs = *(DWORD *)(s + 8);
        DWORD rva = *(DWORD *)(s + 12);
        if (rva >= soi) continue;
        if (rva + vs > soi) vs = soi - rva;
        *(DWORD *)(s + 16) = vs;
        *(DWORD *)(s + 20) = rva;
    }
    DWORD soh = *(DWORD *)(pe + 24 + 60);
    DWORD aligned = (soh + sect_align - 1) & ~(sect_align - 1);
    *(DWORD *)(pe + 24 + 60) = aligned;
}

static void report_write_registers(FILE *f, VmpEmulator *e)
{
    DWORD64 regs[17];
    vmp_emu_regs(e, regs);
    fprintf(f, "  \"registers\": {\n");
    for (int i = 0; i < 17; i++)
        fprintf(f, "    \"%s\": \"0x%llX\"%s\n", vmp_emu_reg_name(i),
                (unsigned long long)regs[i], (i < 16) ? "," : "");
    fprintf(f, "  },\n");
}

static void report_write_analysis(FILE *f, VmpEmulator *e, VmpAnalysis *an, int live_mode)
{
    fprintf(f, "  \"vm_analysis\": {\n");
    fprintf(f, "    \"vmp_sections\": [\n");
    for (int i = 0; i < an->vmp_sec_count; i++) {
        VmpSectionInfo *s = &an->vmp_secs[i];
        fprintf(f, "      {\"name\": \"%s\", \"va\": \"0x%llX\", "
                  "\"size\": \"0x%X\", \"entropy\": %.4f}%s\n",
                s->name, (unsigned long long)s->va, s->vsize, s->entropy,
                (i < an->vmp_sec_count - 1) ? "," : "");
    }
    fprintf(f, "    ],\n");
    fprintf(f, "    \"vm_handler_table\": {\n");
    fprintf(f, "      \"rva\": \"0x%X\",\n", an->table.rva);
    fprintf(f, "      \"total_dwords\": %d,\n", an->table.total_dwords);
    fprintf(f, "      \"nonzero_entries\": %d,\n", an->table.nonzero);
    fprintf(f, "      \"unique_handlers\": %d,\n", an->table.unique);
    fprintf(f, "      \"targets\": {\n");
    fprintf(f, "        \"handler_buffer .n!J\": %d,\n", an->table.in_nj);
    fprintf(f, "        \"original .text (RVA<0x46000)\": %d,\n", an->table.low_text);
    fprintf(f, "        \"mutation stubs .#Y@\": %d\n", an->table.in_y);
    fprintf(f, "      },\n");
    fprintf(f, "      \"sample_targets_rva\": [");
    for (int i = 0; i < an->table.sample_count; i++)
        fprintf(f, "%s\"0x%X\"", i ? ", " : "", an->table.samples[i]);
    fprintf(f, "]\n");
    fprintf(f, "    },\n");
    fprintf(f, "    \"protection_architecture\": \"");
    vj_escape(f, an->protection_arch);
    fprintf(f, "\"");
    if (live_mode) {
        fprintf(f, ",\n    \"live_handler_table\": {\n");
        BYTE tbl[VMP_HANDLER_TABLE_SCAN];
        if (vmp_emu_read_mem(e, e->img.image_base + VMP_HANDLER_TABLE_RVA,
                             tbl, sizeof(tbl))) {
            int nz = 0;
            for (size_t i = 0; i < sizeof(tbl); i++)
                if (tbl[i]) nz++;
            fprintf(f, "      \"rva\": \"0x%X\",\n", VMP_HANDLER_TABLE_RVA);
            fprintf(f, "      \"nonzero_bytes\": %d,\n", nz);
            fprintf(f, "      \"state\": \"%s\"\n",
                    nz >= 64 ? "alive, captured before wipe" : "wiped, VMP anti-forensic");
        } else {
            fprintf(f, "      \"error\": \"read failed\"\n");
        }
        fprintf(f, "    }");
    }
    fprintf(f, "\n  },\n");
}

static int report_is_jump(BYTE b0, BYTE b1)
{
    if (b0 == 0xE8 || b0 == 0xE9 || b0 == 0xEB || b0 == 0xFF ||
        b0 == 0xC3 || b0 == 0xC2)
        return 1;
    if (b0 == 0x0F && b1 >= 0x80 && b1 <= 0x8F) return 1;
    if (b0 >= 0x70 && b0 <= 0x7F) return 1;
    return 0;
}

static void report_write_trace(FILE *f, VmpEmulator *e)
{
    VmpStats *st = e->stats;
    fprintf(f, "  \"last_insns\": [\n");
    int total = st->trace_count < VMP_TRACE_CAP ? st->trace_count : VMP_TRACE_CAP;
    int out = total < 2048 ? total : 2048;
    for (int k = out; k >= 1; k--) {
        VmpTraceInsn *t = &st->trace[(st->trace_pos - k + VMP_TRACE_CAP) % VMP_TRACE_CAP];
        fprintf(f, "    [%llu, \"", (unsigned long long)t->addr);
        for (int b = 0; b < t->len; b++) fprintf(f, "%02x", t->bytes[b]);
        fprintf(f, "\"]%s\n", (k > 1) ? "," : "");
    }
    fprintf(f, "  ],\n");
}

static void report_write_jumps(FILE *f, VmpEmulator *e)
{
    VmpStats *st = e->stats;
    fprintf(f, "  \"jumps\": [\n");
    int total = st->trace_count < VMP_TRACE_CAP ? st->trace_count : VMP_TRACE_CAP;
    int written = 0;
    for (int k = 1; k <= total && written < 256; k++) {
        VmpTraceInsn *t = &st->trace[(st->trace_pos - k + VMP_TRACE_CAP) % VMP_TRACE_CAP];
        if (!report_is_jump(t->bytes[0], t->len > 1 ? t->bytes[1] : 0)) continue;
        fprintf(f, "    [%llu, \"", (unsigned long long)t->addr);
        for (int b = 0; b < t->len; b++) fprintf(f, "%02x", t->bytes[b]);
        fprintf(f, "\"]%s\n", (written < 255 && k < total) ? "," : "");
        written++;
    }
    fprintf(f, "  ],\n");
}

static void report_write(const char *out_dir, VmpEmulator *e, VmpAnalysis *an,
                         const char *target_name, int live_mode,
                         VmpTlsCb *tls, int tls_count)
{
    char path[MAX_PATH];
    snprintf(path, sizeof(path), VMP_PATH_FMT "report.json", out_dir);
    FILE *f = fopen(path, "w");
    if (!f) return;

    VmpStats *st = e->stats;

    fprintf(f, "{\n");
    fprintf(f, "  \"binary\": \"");
    vj_escape(f, target_name);
    fprintf(f, "\",\n");
    fprintf(f, "  \"mode\": \"%s\",\n", live_mode ? "live" : "offline");
    fprintf(f, "  \"stop_reason\": \"%s\",\n", st->stop_reason);
    fprintf(f, "  \"instructions\": %llu,\n", (unsigned long long)st->insns);
    fprintf(f, "  \"elapsed_s\": %.1f,\n", (double)st->elapsed_ms / 1000.0);
    fprintf(f, "  \"exceptions\": %llu,\n", (unsigned long long)st->exceptions);

    fprintf(f, "  \"api_calls\": [\n");
    for (int i = 0; i < st->api_count; i++) {
        VmpApiCall *c = &st->api_calls[i];
        fprintf(f, "    {\"api\": \"");
        vj_escape(f, c->api);
        fprintf(f, "\", \"args\": [\"0x%llX\", \"0x%llX\", \"0x%llX\", \"0x%llX\"]}%s\n",
                (unsigned long long)c->args[0], (unsigned long long)c->args[1],
                (unsigned long long)c->args[2], (unsigned long long)c->args[3],
                (i < st->api_count - 1) ? "," : "");
    }
    fprintf(f, "  ],\n");

    report_write_registers(f, e);
    report_write_analysis(f, e, an, live_mode);

    if (live_mode) {
        fprintf(f, "  \"tls_callbacks\": \"skip, live snapshot callbacks already ran\",\n");
    } else {
        fprintf(f, "  \"tls_callbacks\": [\n");
        for (int i = 0; i < tls_count; i++)
            fprintf(f, "    {\"rva\": \"0x%llX\", \"ok\": %s}%s\n",
                    (unsigned long long)tls[i].rva, tls[i].ok ? "true" : "false",
                    (i < tls_count - 1) ? "," : "");
        fprintf(f, "  ],\n");
    }

    report_write_trace(f, e);
    report_write_jumps(f, e);

    fprintf(f, "  \"stack_hex\": \"");
    DWORD64 regs[17];
    if (vmp_emu_regs(e, regs)) {
        BYTE stack[0x800];
        if (vmp_emu_read_mem(e, regs[4] - 0x200, stack, sizeof(stack)))
            for (size_t i = 0; i < sizeof(stack); i++) fprintf(f, "%02x", stack[i]);
    }
    fprintf(f, "\"");

    if (live_mode) {
        fprintf(f, ",\n  \"live_iat_snapshot\": \"");
        for (int i = 0; i < (int)e->live_iat_size; i++)
            fprintf(f, "%02x", e->live_iat[i]);
        fprintf(f, "\",\n");
        const char *base = get_basename(e->live_dump_path);
        fprintf(f, "  \"live_dump_source\": \"");
        vj_escape(f, base ? base : "");
        fprintf(f, "\"\n");
    } else {
        fprintf(f, "\n");
    }
    fprintf(f, "}\n");
    fclose(f);
    printf("[+] report: %s\n", path);
}

static int memory_dump_write(const char *out_dir, VmpEmulator *e)
{
    DWORD soi = e->img.size_of_image;
    BYTE *buf = (BYTE *)malloc(soi);
    if (!buf) return 0;
    if (!vmp_emu_read_mem(e, e->img.image_base, buf, soi)) {
        free(buf);
        return 0;
    }
    repair_self_map(buf, soi);

    char path[MAX_PATH];
    snprintf(path, sizeof(path), VMP_PATH_FMT "memory_dump.bin", out_dir);
    FILE *f = fopen(path, "wb");
    if (!f) { free(buf); return 0; }
    fwrite(buf, 1, soi, f);
    fclose(f);
    free(buf);
    printf("[+] memory dump: %s, %u bytes\n", path, soi);
    return 1;
}

static void print_analysis(VmpAnalysis *an, VmpImage *img)
{
    printf("[*] VM sections by entropy:\n");
    for (int i = 0; i < an->vmp_sec_count; i++)
        printf("    %-12s va=0x%llX size=0x%X entropy=%.4f\n",
               an->vmp_secs[i].name, (unsigned long long)an->vmp_secs[i].va,
               an->vmp_secs[i].vsize, an->vmp_secs[i].entropy);
    if (an->table.found) {
        printf("[*] handler table @RVA 0x%X: %d dwords, %d nonzero, %d unique, "
               "%d into .n!J, %d low, %d into .#Y@\n",
               an->table.rva, an->table.total_dwords, an->table.nonzero,
               an->table.unique, an->table.in_nj, an->table.low_text, an->table.in_y);
    } else {
        printf("[*] handler table: %s\n", an->table.error);
    }
    printf("[*] %s\n", an->protection_arch);
}

static void devirt_mkdirs(const char *path)
{
#ifdef _WIN32
    char sub[MAX_PATH];
    snprintf(sub, sizeof(sub), "%s\\out", path);
    CreateDirectoryA(path, NULL);
    CreateDirectoryA(sub, NULL);
#else
    char sub[MAX_PATH];
    snprintf(sub, sizeof(sub), "%s/out", path);
    mkdir(path, 0777);
    mkdir(sub, 0777);
#endif
}

int vmpdevirt_run(VmpDevirtOptions *opt)
{
    devirt_mkdirs(opt->out_dir);
    if (!vmp_emu_available()) {
        printf("[-] vmpdevirt: libunicorn not available, %s\n", vmp_emu_error(NULL));
        return 1;
    }

    VmpEmulator *e = vmp_emu_create(opt->pe_path, opt->max_steps);
    if (!e) {
        printf("[-] vmpdevirt: %s\n", vmp_emu_error(NULL));
        return 1;
    }
    e->orig_entry_rva = e->img.entry_rva;

    VmpAnalysis an;
    vmp_analyze(&e->img, &an);
    print_analysis(&an, &e->img);

    int live_mode = 0;
    VmpSidecar live_sc;
    memset(&live_sc, 0, sizeof(live_sc));
    if (opt->live_dump[0]) {
        FILE *probe = fopen(opt->live_dump, "rb");
        if (probe) {
            fclose(probe);
            printf("[*] LIVE mode: loading snapshot %s\n", opt->live_dump);
            if (vmp_snapshot_load(e, opt->live_dump,
                                  opt->sidecar[0] ? opt->sidecar : NULL, &live_sc))
                live_mode = 1;
        } else {
            printf("[!] live dump not found: %s, staying offline\n", opt->live_dump);
        }
    }

    VmpTlsCb tls[16];
    int tls_count = 0;
    const char *reason;

    if (live_mode) {
        if (opt->live_stack[0]) {
            vmp_snapshot_stack_load(e, opt->live_stack, opt->live_stack_base);
        } else if (live_sc.stack_size > 0 && live_sc.tag[0]) {
            char auto_stack[MAX_PATH];
            const char *slash = strrchr(opt->live_dump, '\\');
            const char *fwd = strrchr(opt->live_dump, '/');
            const char *dir_end = (slash > fwd) ? slash : fwd;
            int dir_len = dir_end ? (int)(dir_end - opt->live_dump + 1) : 0;
            snprintf(auto_stack, sizeof(auto_stack), "%.*sstack_%s.bin",
                     dir_len, opt->live_dump, live_sc.tag);
            FILE *sf = fopen(auto_stack, "rb");
            if (sf) {
                fclose(sf);
                printf("[*] LIVE: auto stack dump %s\n", auto_stack);
                vmp_snapshot_stack_load(e, auto_stack, live_sc.stack_limit);
            }
        }
        if (live_sc.have_regs)
            vmp_emu_set_regs(e, live_sc.regs);
    }

    if (live_mode) {
        DWORD64 entry_rva = opt->have_live_entry ? opt->live_entry_rva
                                                 : e->img.entry_rva;
        if (live_sc.have_regs && !opt->have_live_entry) {
            DWORD64 rip = live_sc.regs[16];
            if (rip >= e->img.image_base &&
                rip < e->img.image_base + e->img.size_of_image)
                entry_rva = rip - e->img.image_base;
        }
        DWORD64 entry_va = e->img.image_base + entry_rva;
        printf("[*] LIVE: emulating from VA 0x%llX, decrypted state, no rolling\n",
               (unsigned long long)entry_va);
        e->stats->insns = 0;
        reason = vmp_emu_run(e, entry_va, opt->timeout_s);
    } else {
        printf("[*] TLS callbacks before EP, like the real loader:\n");
        tls_count = vmp_emu_run_tls(e, tls, 16);
        for (int i = 0; i < tls_count; i++)
            printf("    rva=0x%llX %s%s%s\n", (unsigned long long)tls[i].rva,
                   tls[i].ok ? "ok" : "failed",
                   tls[i].ok ? "" : ": ", tls[i].ok ? "" : tls[i].err);
        printf("[*] emulating from EP VA 0x%llX\n",
               (unsigned long long)(e->img.image_base + e->img.entry_rva));
        e->stats->insns = 0;
        reason = vmp_emu_run(e, e->img.image_base + e->img.entry_rva, opt->timeout_s);
    }

    printf("[*] stopped: %s, insns=%llu, exceptions=%llu, api_calls=%d\n",
           reason, (unsigned long long)e->stats->insns,
           (unsigned long long)e->stats->exceptions, e->stats->api_count);
    for (int i = 0; i < e->stats->api_count && i < 20; i++)
        printf("    %s args=%llX %llX %llX %llX\n", e->stats->api_calls[i].api,
               (unsigned long long)e->stats->api_calls[i].args[0],
               (unsigned long long)e->stats->api_calls[i].args[1],
               (unsigned long long)e->stats->api_calls[i].args[2],
               (unsigned long long)e->stats->api_calls[i].args[3]);
    if (live_mode && e->orig_code_entry_valid)
        printf("[+] original code entry: RVA 0x%llX, transfer to original code proven\n",
               (unsigned long long)(e->orig_code_entry - e->img.image_base));

    const char *target_name = get_basename(opt->pe_path);
    report_write(opt->out_dir, e, &an, target_name, live_mode, tls, tls_count);
    memory_dump_write(opt->out_dir, e);

    if (live_mode) {
        char imports_path[MAX_PATH];
        snprintf(imports_path, sizeof(imports_path),
                 VMP_PATH_FMT "imports_rebuilt.bin", opt->out_dir);
        vmp_snapshot_rebuild_imports(e, imports_path);

        if (opt->run_smt) {
            char dump_path[MAX_PATH];
            snprintf(dump_path, sizeof(dump_path),
                     VMP_PATH_FMT "memory_dump.bin", opt->out_dir);
            if (opt->have_live_entry) e->orig_entry_rva = (DWORD)opt->live_entry_rva;
            vmp_snapshot_smt_cross(e, dump_path, opt->out_dir, target_name);
        }
    }

    if (opt->run_lift) {
        char report_path[MAX_PATH];
        snprintf(report_path, sizeof(report_path),
                 VMP_PATH_FMT "report.json", opt->out_dir);
        vmp_lift_run(report_path, opt->out_dir);
    }

    vmp_emu_destroy(e);
    return 0;
}

int vmp_live_capture_cli(const char *exe_path, const char *out_dir,
                         int warmup_ms, int decrypt_timeout_ms,
                         int settle_ms, int poll_ms, int keep_running)
{
    int rc = vmp_live_capture(exe_path, out_dir, warmup_ms, decrypt_timeout_ms,
                              settle_ms, poll_ms, keep_running);
    if (rc == VMP_LIVE_OK) {
        printf("[*] live capture done: %s\n", out_dir);
        printf("[*] next, offline: --devirt %s --live-dump %s\\dump_t2_text.bin "
               "--sidecar %s\\dump_t2_text.sidecar.json\n",
               exe_path, out_dir, out_dir);
    }
    return rc;
}
