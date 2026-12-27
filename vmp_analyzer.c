#include "vmpdevirt.h"
#include <math.h>

double vmp_entropy(const BYTE *p, size_t n)
{
    if (!p || n == 0) return 0.0;
    size_t counts[256];
    memset(counts, 0, sizeof(counts));
    for (size_t i = 0; i < n; i++) counts[p[i]]++;
    double e = 0.0;
    for (int i = 0; i < 256; i++) {
        if (!counts[i]) continue;
        double p_i = (double)counts[i] / (double)n;
        e -= p_i * log2(p_i);
    }
    return e;
}

static int vmp_section_by_name(const VmpImage *img, const char *name, VmpSection *out)
{
    for (int i = 0; i < img->sec_count; i++) {
        if (strstr(img->secs[i].name, name)) {
            *out = img->secs[i];
            return 1;
        }
    }
    return 0;
}

static int vmp_section_of_rva(const VmpImage *img, DWORD rva)
{
    for (int i = 0; i < img->sec_count; i++) {
        const VmpSection *s = &img->secs[i];
        DWORD vlen = s->vsize ? s->vsize : s->raw_size;
        if (rva >= s->rva && rva < s->rva + vlen) return i;
    }
    return -1;
}

static int vmp_table_stats_from(const VmpImage *img, DWORD ht_rva, const BYTE *data,
                                DWORD dword_count, const char *sec_name, VmpHandlerTable *out)
{
    memset(out, 0, sizeof(*out));
    out->rva = ht_rva;
    strncpy(out->table_sec, sec_name, sizeof(out->table_sec) - 1);

    DWORD vals[4096];
    DWORD n = dword_count > 4096 ? 4096 : dword_count;
    int nz = 0;
    for (DWORD i = 0; i < n; i++) {
        DWORD v = *(DWORD *)(data + i * 4);
        if (v) vals[nz++] = v;
    }
    out->total_dwords = (int)n;
    out->nonzero = nz;

    for (int i = 1; i < nz; i++) {
        DWORD key = vals[i];
        int j = i - 1;
        while (j >= 0 && vals[j] > key) {
            vals[j + 1] = vals[j];
            j--;
        }
        vals[j + 1] = key;
    }

    int sec_hits[MAX_SECTIONS];
    memset(sec_hits, 0, sizeof(sec_hits));
    int uniq = 0, table_sec_idx = -1;
    for (int i = 0; i < img->sec_count; i++)
        if (strcmp(img->secs[i].name, sec_name) == 0) table_sec_idx = i;

    for (int i = 0; i < nz; i++) {
        if (i > 0 && vals[i] == vals[i - 1]) continue;
        if (out->sample_count < 10) out->samples[out->sample_count++] = vals[i];
        uniq++;
        int si = vmp_section_of_rva(img, vals[i]);
        if (si >= 0) sec_hits[si]++;
    }
    out->unique = uniq;

    int best = -1;
    for (int i = 0; i < img->sec_count; i++) {
        if (i == table_sec_idx) continue;
        if (best < 0 || sec_hits[i] > sec_hits[best]) best = i;
    }
    out->in_nj = (best >= 0) ? sec_hits[best] : 0;
    out->in_y = (table_sec_idx >= 0) ? sec_hits[table_sec_idx] : 0;
    out->low_text = uniq - out->in_nj - out->in_y;
    if (best >= 0) {
        strncpy(out->buffer_sec, img->secs[best].name, sizeof(out->buffer_sec) - 1);
        out->buffer_sec_rva = img->secs[best].rva;
    }
    out->found = 1;
    return 1;
}

static int vmp_table_scan_section(const VmpImage *img, const VmpSection *s, VmpHandlerTable *out)
{
    DWORD raw = s->raw_size;
    if ((size_t)s->raw_ptr + raw > img->size) raw = (DWORD)(img->size - s->raw_ptr);
    if (raw < 0x1000) return 0;
    const BYTE *data = img->data + s->raw_ptr;

    DWORD win = 128;
    DWORD need = win / 4 * 3;
    DWORD best_off = 0, best_hits = 0;

    DWORD hits = 0;
    for (DWORD i = 0; i < win; i++) {
        DWORD v = *(DWORD *)(data + i * 4);
        if (v && v < img->size_of_image) hits++;
    }
    if (hits >= need) { best_hits = hits; best_off = 0; }

    DWORD max_off = raw / 4 >= win ? raw / 4 - win : 0;
    for (DWORD off = 1; off <= max_off; off++) {
        DWORD v_old = *(DWORD *)(data + (off - 1) * 4);
        if (v_old && v_old < img->size_of_image) hits--;
        DWORD v_new = *(DWORD *)(data + (off + win - 1) * 4);
        if (v_new && v_new < img->size_of_image) hits++;
        if (hits > best_hits) {
            best_hits = hits;
            best_off = off * 4;
        }
    }
    if (best_hits < need) return 0;

    DWORD start = best_off;
    for (;;) {
        DWORD bad = 0, adv = 0, plausible = 0;
        while (start >= (adv + 1) * 4) {
            DWORD v = *(DWORD *)(data + start - (adv + 1) * 4);
            if (v == 0) { adv++; continue; }
            if (v < img->size_of_image) { plausible = 1; break; }
            bad++;
            adv++;
            if (bad >= 3) break;
        }
        if (bad >= 3) break;
        if (!plausible) {
            start = (start >= adv * 4) ? start - adv * 4 : 0;
            break;
        }
        start -= (adv + 1) * 4;
    }

    DWORD end = best_off + win * 4;
    for (;;) {
        DWORD bad = 0, adv = 0, plausible = 0;
        while (end + (adv + 1) * 4 <= raw) {
            DWORD v = *(DWORD *)(data + end + adv * 4);
            if (v == 0) { adv++; continue; }
            if (v < img->size_of_image) { plausible = 1; break; }
            bad++;
            adv++;
            if (bad >= 3) break;
        }
        if (bad >= 3) break;
        if (!plausible) {
            end += adv * 4;
            if (end > raw) end = raw;
            break;
        }
        end += (adv + 1) * 4;
    }
    if (end > raw) end = raw;

    DWORD dwords = (end - start) / 4;
    if (dwords < 128) return 0;

    DWORD ht_rva = s->rva + start;
    printf("[*] handler table discovered by generic scan: section %s RVA 0x%X, %u dwords\n",
           s->name, ht_rva, dwords);
    return vmp_table_stats_from(img, ht_rva, data + start, dwords, s->name, out);
}

static int vmp_handler_table_scan(const VmpImage *img, VmpHandlerTable *out)
{
    memset(out, 0, sizeof(*out));

    int tried[MAX_SECTIONS];
    memset(tried, 0, sizeof(tried));
    VmpHandlerTable best;
    int have_best = 0;

    for (int i = 0; i < img->sec_count; i++) {
        const VmpSection *s = &img->secs[i];
        if (s->raw_size < 0x1000) continue;
        if (!(s->characteristics & 0x20000000)) continue;
        if ((size_t)s->raw_ptr + s->raw_size > img->size) continue;
        DWORD scan = s->raw_size > 2000000 ? 2000000 : s->raw_size;
        if (vmp_entropy(img->data + s->raw_ptr, scan) < 6.5) continue;

        VmpHandlerTable t;
        if (vmp_table_scan_section(img, s, &t)) {
            tried[i] = 1;
            if (!have_best || t.unique > best.unique) {
                best = t;
                have_best = 1;
            }
        }
    }

    if (have_best) {
        *out = best;
        return 1;
    }
    snprintf(out->error, sizeof(out->error), "no dense handler table in any section");
    return 0;
}

static int vmp_handler_table_stats(const VmpImage *img, DWORD ht_rva, VmpHandlerTable *out)
{
    memset(out, 0, sizeof(*out));
    out->rva = ht_rva;

    VmpSection sec;
    if (!vmp_section_by_name(img, ".#Y@", &sec)) {
        snprintf(out->error, sizeof(out->error), "no .#Y@ section");
        return 0;
    }

    DWORD off = sec.raw_ptr + (ht_rva - sec.rva);
    DWORD end_off = sec.raw_ptr + sec.raw_size;
    if (off >= end_off || (size_t)end_off > img->size) {
        snprintf(out->error, sizeof(out->error), "table outside .#Y@ raw data");
        return 0;
    }
    DWORD avail = end_off - off;
    if (avail > 16384) avail = 16384;
    if ((size_t)off + avail > img->size) avail = (DWORD)(img->size - off);

    return vmp_table_stats_from(img, ht_rva, img->data + off, avail / 4, ".#Y@", out);
}

int vmp_analyze(const VmpImage *img, VmpAnalysis *out)
{
    memset(out, 0, sizeof(*out));

    for (int i = 0; i < img->sec_count && out->vmp_sec_count < MAX_SECTIONS; i++) {
        const VmpSection *s = &img->secs[i];
        if (s->raw_size < 0x1000) continue;
        if (!(s->characteristics & 0x20000000)) continue;
        if ((size_t)s->raw_ptr + s->raw_size > img->size) continue;
        DWORD scan = s->raw_size;
        if (scan > 2000000) scan = 2000000;
        double e = vmp_entropy(img->data + s->raw_ptr, scan);
        if (e > 7.0) {
            VmpSectionInfo *info = &out->vmp_secs[out->vmp_sec_count++];
            memcpy(info->name, s->name, sizeof(info->name));
            info->va = img->image_base + s->rva;
            info->vsize = s->vsize;
            info->entropy = e;
        }
    }

    if (!vmp_handler_table_scan(img, &out->table))
        vmp_handler_table_stats(img, VMP_HANDLER_TABLE_RVA, &out->table);

    int zeroed = 0;
    for (int i = 0; i < img->sec_count; i++)
        if (img->secs[i].vsize > 0 && img->secs[i].raw_size == 0) zeroed++;

    if (out->table.found) {
        snprintf(out->protection_arch, sizeof(out->protection_arch),
                 "VMProtect 3.x scheme: handler table in %s at RVA 0x%X, %d dwords, "
                 "%d nonzero, %d unique targets, %d into handler buffer %s; "
                 "%d of %d sections zeroed on disk, original code exists only after "
                 "runtime decryption",
                 out->table.table_sec, out->table.rva, out->table.total_dwords,
                 out->table.nonzero, out->table.unique, out->table.in_nj,
                 out->table.buffer_sec, zeroed, img->sec_count);
    } else {
        snprintf(out->protection_arch, sizeof(out->protection_arch),
                 "VMProtect 3.x scheme: no handler table recovered, %s; "
                 "%d of %d sections zeroed on disk, original code exists only after "
                 "runtime decryption",
                 out->table.error, zeroed, img->sec_count);
    }
    return 1;
}
