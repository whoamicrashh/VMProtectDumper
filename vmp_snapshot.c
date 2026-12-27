#include "vmpdevirt.h"
#include "smtengine.h"

static DWORD64 sidecar_hex(const char *s)
{
    if (!s) return 0;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s += 2;
    return strtoull(s, NULL, 16);
}

static int sidecar_hex_bytes(const char *s, BYTE *out, int cap)
{
    if (!s) return 0;
    int n = 0;
    for (const char *p = s; *p && p[1] && n < cap; p += 2) {
        unsigned v;
        if (sscanf(p, "%2x", &v) != 1) break;
        out[n++] = (BYTE)v;
    }
    return n;
}

int vmp_sidecar_load(VmpSidecar *sc, const char *path)
{
    memset(sc, 0, sizeof(*sc));
    VjNode *root = vj_parse_file(path);
    if (!root) return 0;

    VjNode *n;
    n = vj_get(root, "tag");
    const char *tag = vj_str(n);
    if (tag) strncpy(sc->tag, tag, sizeof(sc->tag) - 1);

    n = vj_get(root, "pid");
    sc->pid = (DWORD)vj_num(n);

    n = vj_get(root, "image_base");
    const char *base_s = vj_str(n);
    if (base_s) sc->image_base = sidecar_hex(base_s);

    n = vj_get(root, "image_size");
    const char *size_s = vj_str(n);
    if (size_s) sc->image_size = sidecar_hex(size_s);

    n = vj_get(root, "modules");
    if (n && n->type == VJ_ARR) {
        int count = vj_len(n);
        if (count > VMP_MAX_MODULES) count = VMP_MAX_MODULES;
        for (int i = 0; i < count; i++) {
            VjNode *mod = vj_index(n, i);
            if (!mod || mod->type != VJ_ARR) continue;
            VjNode *b = vj_index(mod, 0);
            VjNode *s = vj_index(mod, 1);
            VjNode *p = vj_index(mod, 2);
            const char *bs = vj_str(b);
            const char *ps = vj_str(p);
            VmpSidecarModule *m = &sc->modules[sc->module_count];
            m->base = bs ? sidecar_hex(bs) : (DWORD64)vj_num(b);
            m->size = s ? (DWORD64)vj_num(s) : 0;
            if (ps) strncpy(m->path, ps, MAX_PATH - 1);
            sc->module_count++;
        }
    }

    n = vj_get(root, "iat_rva_0x1b92000_hex");
    sc->iat_len = sidecar_hex_bytes(vj_str(n), sc->iat, sizeof(sc->iat));

    n = vj_get(root, "handler_table_rva_0x466d000_hex");
    sc->ht_len = sidecar_hex_bytes(vj_str(n), sc->ht, sizeof(sc->ht));

    n = vj_get(root, "context_hex");
    const char *ctx_hex = vj_str(n);
    if (ctx_hex) {
        BYTE raw[17 * 8];
        int got = sidecar_hex_bytes(ctx_hex, raw, sizeof(raw));
        if (got == 17 * 8) {
            for (int i = 0; i < 17; i++) {
                DWORD64 v = 0;
                for (int b = 7; b >= 0; b--)
                    v = (v << 8) | raw[i * 8 + b];
                sc->regs[i] = v;
            }
            sc->have_regs = 1;
        }
    }

    n = vj_get(root, "stack_base");
    const char *sb = vj_str(n);
    if (sb) sc->stack_base = sidecar_hex(sb);
    n = vj_get(root, "stack_limit");
    const char *sl = vj_str(n);
    if (sl) sc->stack_limit = sidecar_hex(sl);
    n = vj_get(root, "stack_size");
    const char *sz = vj_str(n);
    if (sz) sc->stack_size = sidecar_hex(sz);

    vj_free(root);
    return 1;
}

int vmp_snapshot_load(VmpEmulator *e, const char *dump_path, const char *sidecar_path,
                      VmpSidecar *sc_out)
{
    if (!e) return 0;

    char auto_sc[MAX_PATH];
    if (!sidecar_path) {
        size_t dl = strlen(dump_path);
        size_t cut = 0;
        if (dl > 4 && strcmp(dump_path + dl - 4, ".bin") == 0) cut = 4;
        snprintf(auto_sc, sizeof(auto_sc), "%.*s.sidecar.json",
                 (int)(dl - cut), dump_path);
        FILE *probe = fopen(auto_sc, "rb");
        if (!probe) {
            snprintf(auto_sc, sizeof(auto_sc), "%s.sidecar.json", dump_path);
            probe = fopen(auto_sc, "rb");
        }
        if (probe) {
            fclose(probe);
            sidecar_path = auto_sc;
            printf("[*] sidecar auto-discovered: %s\n", auto_sc);
        }
    }

    if (!vmp_emu_load_live(e, dump_path, sidecar_path)) return 0;

    if (sidecar_path) {
        VmpSidecar sc;
        memset(&sc, 0, sizeof(sc));
        if (vmp_sidecar_load(&sc, sidecar_path)) {
            printf("[*] sidecar: tag=%s pid=%lu base=0x%llX size=0x%llX modules=%d\n",
                   sc.tag, (unsigned long)sc.pid,
                   (unsigned long long)sc.image_base,
                   (unsigned long long)sc.image_size, sc.module_count);
            if (sc.iat_len && !e->live_iat_size) {
                DWORD want = sc.iat_len;
                if (want > sizeof(e->live_iat)) want = sizeof(e->live_iat);
                memcpy(e->live_iat, sc.iat, want);
                e->live_iat_size = want;
            }
            if (sc_out) *sc_out = sc;
        } else {
            printf("[!] sidecar unreadable: %s\n", sidecar_path);
        }
    }
    return 1;
}

static void snap_wr64(BYTE *p, DWORD64 v)
{
    for (int i = 0; i < 8; i++) p[i] = (BYTE)((v >> (8 * i)) & 0xFF);
}

static void snap_wr32(BYTE *p, DWORD v)
{
    for (int i = 0; i < 4; i++) p[i] = (BYTE)((v >> (8 * i)) & 0xFF);
}

static void snap_wr16(BYTE *p, WORD v)
{
    p[0] = (BYTE)(v & 0xFF);
    p[1] = (BYTE)((v >> 8) & 0xFF);
}

static DWORD snap_align_up(DWORD v, DWORD a)
{
    return (a == 0) ? v : ((v + a - 1) & ~(a - 1));
}

int vmp_snapshot_rebuild_imports(VmpEmulator *e, const char *out_path)
{
    if (!e) return 0;
    VmpImage *img = &e->img;
    DWORD soi = img->size_of_image;

    VmpImportSlot slots[VMP_MAX_IMPORTS];
    int slot_count = vmp_image_imports(img, slots, VMP_MAX_IMPORTS);
    if (!slot_count) {
        printf("[*] VID offline: no imports on disk, fresh import directory skipped\n");
        return 0;
    }

    DWORD64 values[VMP_MAX_IMPORTS];
    int resolved = 0;
    for (int i = 0; i < slot_count; i++) {
        values[i] = 0;
        if (vmp_emu_read_mem(e, img->image_base + slots[i].slot_rva, &values[i], 8) && values[i])
            resolved++;
    }
    if (!resolved) {
        printf("[*] VID offline: snapshot IAT is empty, fresh import directory skipped\n");
        return 0;
    }

    BYTE *buf = (BYTE *)calloc(1, soi);
    if (!buf) return 0;
    if (!vmp_emu_read_mem(e, img->image_base, buf, soi)) {
        free(buf);
        return 0;
    }

    DWORD pe_off = *(DWORD *)(buf + 0x3C);
    if (pe_off == 0 || pe_off + 264 > soi || buf[pe_off] != 'P' || buf[pe_off + 1] != 'E') {
        free(buf);
        return 0;
    }
    BYTE *pe = buf + pe_off;
    WORD ns = *(WORD *)(pe + 6);
    DWORD sect_align = *(DWORD *)(pe + 24 + 32);
    if (!sect_align) sect_align = 0x1000;
    int dd_base = 24 + 112;

    char dlls[VMP_MAX_IMPORTS][64];
    int ndll = 0;
    int per_dll[VMP_MAX_IMPORTS];
    for (int i = 0; i < VMP_MAX_IMPORTS; i++) per_dll[i] = 0;
    for (int i = 0; i < slot_count; i++) {
        int found = -1;
        for (int k = 0; k < ndll; k++)
            if (_stricmp_null_safe(dlls[k], slots[i].dll) == 0) { found = k; break; }
        if (found < 0) {
            strncpy(dlls[ndll], slots[i].dll, 63);
            found = ndll++;
        }
        per_dll[found]++;
    }

    DWORD idt_off = 0;
    DWORD idt_len = (DWORD)(ndll + 1) * 20;
    DWORD names_off = idt_off + idt_len;
    DWORD names_len = 0;
    for (int k = 0; k < ndll; k++)
        names_len += (DWORD)strlen(dlls[k]) + 1;
    DWORD ibn_off = names_off + names_len;
    DWORD ibn_len = 0;
    for (int i = 0; i < slot_count; i++)
        ibn_len += (DWORD)strlen(slots[i].func) + 3;
    DWORD int_off = snap_align_up(ibn_off + ibn_len, 16);
    DWORD int_len = 0;
    for (int k = 0; k < ndll; k++)
        int_len += (DWORD)(per_dll[k] + 1) * 8;
    DWORD ft_off = int_off + int_len;
    DWORD blob_len = ft_off + int_len;

    DWORD vid_rva = snap_align_up(soi, sect_align);
    BYTE *blob = (BYTE *)calloc(1, blob_len);
    if (!blob) { free(buf); return 0; }

    DWORD name_pos = names_off;
    DWORD name_rva_of_dll[VMP_MAX_IMPORTS];
    for (int k = 0; k < ndll; k++) {
        name_rva_of_dll[k] = vid_rva + name_pos;
        strcpy((char *)blob + name_pos, dlls[k]);
        name_pos += (DWORD)strlen(dlls[k]) + 1;
    }

    DWORD ibn_pos = ibn_off;
    DWORD ibn_of_slot[VMP_MAX_IMPORTS];
    for (int i = 0; i < slot_count; i++) {
        ibn_of_slot[i] = vid_rva + ibn_pos;
        snap_wr16(blob + ibn_pos, slots[i].hint);
        strcpy((char *)blob + ibn_pos + 2, slots[i].func);
        ibn_pos += (DWORD)strlen(slots[i].func) + 3;
    }

    DWORD int_pos = int_off;
    DWORD ft_pos = ft_off;
    for (int k = 0; k < ndll; k++) {
        DWORD oft_rva = vid_rva + int_pos;
        DWORD ft_rva = vid_rva + ft_pos;
        snap_wr32(blob + idt_off + (DWORD)k * 20 + 0, oft_rva);
        snap_wr32(blob + idt_off + (DWORD)k * 20 + 12, name_rva_of_dll[k]);
        snap_wr32(blob + idt_off + (DWORD)k * 20 + 16, ft_rva);
        for (int i = 0; i < slot_count; i++) {
            if (_stricmp_null_safe(dlls[k], slots[i].dll) != 0) continue;
            snap_wr64(blob + int_pos, ibn_of_slot[i]);
            snap_wr64(blob + ft_pos, values[i]);
            int_pos += 8;
            ft_pos += 8;
        }
        snap_wr64(blob + int_pos, 0);
        snap_wr64(blob + ft_pos, 0);
        int_pos += 8;
        ft_pos += 8;
    }

    snap_wr32(pe + dd_base + 0, vid_rva);
    snap_wr32(pe + dd_base + 4, idt_len);
    snap_wr32(pe + 24 + 56, vid_rva + snap_align_up(blob_len, sect_align));

    BYTE *sh = pe + 24 + 240 + (DWORD)ns * 40;
    memset(sh, 0, 40);
    memcpy(sh, ".vid", 4);
    snap_wr32(sh + 8, blob_len);
    snap_wr32(sh + 12, vid_rva);
    snap_wr32(sh + 16, blob_len);
    snap_wr32(sh + 20, vid_rva);
    snap_wr32(sh + 36, 0xC0000040);
    snap_wr16(pe + 6, (WORD)(ns + 1));

    FILE *f = fopen(out_path, "wb");
    if (!f) {
        free(blob);
        free(buf);
        return 0;
    }
    fwrite(buf, 1, soi, f);
    fwrite(blob, 1, blob_len, f);
    fclose(f);
    free(blob);
    free(buf);

    printf("[+] VID offline: fresh import directory rebuilt from snapshot: %d DLL(s), "
           "%d slot(s), %d resolved from live IAT, .vid RVA=0x%X, out=%s\n",
           ndll, slot_count, resolved, vid_rva, out_path);
    return resolved;
}

int vmp_snapshot_stack_load(VmpEmulator *e, const char *stack_path, DWORD64 base)
{
    if (!e || !stack_path) return 0;
    FILE *f = fopen(stack_path, "rb");
    if (!f) {
        printf("[-] stack dump not found: %s\n", stack_path);
        return 0;
    }
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz <= 0 || sz > 0x400000) { fclose(f); return 0; }
    BYTE *buf = (BYTE *)malloc((size_t)sz);
    if (!buf) { fclose(f); return 0; }
    if (fread(buf, 1, (size_t)sz, f) != (size_t)sz) {
        free(buf);
        fclose(f);
        return 0;
    }
    fclose(f);
    DWORD64 addr = base ? base : VMP_FAKE_STACK - 0x10000;
    if (!vmp_emu_ensure_mem(e, addr, (size_t)sz)) {
        printf("[-] stack region 0x%llX cannot be mapped\n",
               (unsigned long long)addr);
        free(buf);
        return 0;
    }
    int ok = vmp_emu_write_mem(e, addr, buf, (size_t)sz);
    free(buf);
    if (ok)
        printf("[+] live stack seeded: %s at 0x%llX, 0x%lX bytes\n",
               stack_path, (unsigned long long)addr, (unsigned long)sz);
    return ok;
}

int vmp_snapshot_smt_cross(VmpEmulator *e, const char *dump_path,
                           const char *out_dir, const char *target_name)
{
    if (!e) return 0;
    VmpImage *img = &e->img;

    static SmtCatalogEntry catalog[VMP_MAX_IMPORTS];
    static tu32 slot_rvas[VMP_MAX_IMPORTS];
    int slot_count = 0;

    VmpImportSlot slots[VMP_MAX_IMPORTS];
    int n = vmp_image_imports(img, slots, VMP_MAX_IMPORTS);
    for (int i = 0; i < n; i++) {
        DWORD64 val = 0;
        vmp_emu_read_mem(e, img->image_base + slots[i].slot_rva, &val, 8);
        if (!val) continue;
        SmtCatalogEntry *cat = &catalog[slot_count];
        strncpy(cat->module, slots[i].dll, sizeof(cat->module) - 1);
        strncpy(cat->function, slots[i].func, sizeof(cat->function) - 1);
        cat->addr = val;
        slot_rvas[slot_count] = slots[i].slot_rva;
        slot_count++;
    }

    static SmtContext ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.image_base = img->image_base;
    ctx.image_size = img->size_of_image;
    ctx.machine = img->machine;
    ctx.ep_rva = e->orig_entry_rva;
    strncpy(ctx.dump_path, dump_path, SMT_MAX_PATH - 1);
    strncpy(ctx.output_dir, out_dir, SMT_MAX_PATH - 1);
    strncpy(ctx.target_name, target_name, sizeof(ctx.target_name) - 1);
    ctx.catalog = catalog;
    ctx.catalog_count = slot_count;
    ctx.slot_rvas = slot_rvas;
    ctx.slot_count = slot_count;
    ctx.trace_enabled = 1;

    printf("[*] SMT cross: snapshot dump=%s, catalog=%d real exports, entry RVA=0x%X\n",
           dump_path, slot_count, ctx.ep_rva);
    int r = smt_engine_run(&ctx);
    printf("[*] SMT cross: engine result=%d fixes=%d\n", r, ctx.fix_count);
    return r >= 0;
}
