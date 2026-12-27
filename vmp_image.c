#include "vmpdevirt.h"

int vmp_image_rva_to_off(const VmpImage *img, DWORD rva, DWORD *off)
{
    for (int i = 0; i < img->sec_count; i++) {
        const VmpSection *s = &img->secs[i];
        DWORD vlen = s->vsize ? s->vsize : s->raw_size;
        if (rva >= s->rva && rva < s->rva + vlen) {
            DWORD delta = rva - s->rva;
            if (delta >= s->raw_size) return 0;
            *off = s->raw_ptr + delta;
            if (*off >= (DWORD)img->size) return 0;
            return 1;
        }
    }
    if (rva < img->size_of_headers) {
        *off = rva;
        return 1;
    }
    return 0;
}

int vmp_image_load(VmpImage *img, const char *path)
{
    memset(img, 0, sizeof(*img));

    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    fseek(f, 0, SEEK_END);
    long fsz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (fsz < 0x200 || fsz > 256 * 1024 * 1024) { fclose(f); return 0; }

    img->data = (BYTE *)malloc((size_t)fsz);
    if (!img->data) { fclose(f); return 0; }
    size_t rd = fread(img->data, 1, (size_t)fsz, f);
    fclose(f);
    if (rd != (size_t)fsz) { vmp_image_free(img); return 0; }
    img->size = rd;

    if (img->data[0] != 'M' || img->data[1] != 'Z') { vmp_image_free(img); return 0; }
    if (img->size < 0x40) { vmp_image_free(img); return 0; }
    DWORD pe_off = *(DWORD *)(img->data + 0x3C);
    if ((size_t)pe_off + 264 > img->size) { vmp_image_free(img); return 0; }
    BYTE *pe = img->data + pe_off;
    if (*(DWORD *)pe != 0x00004550) { vmp_image_free(img); return 0; }

    img->machine = *(WORD *)(pe + 4);
    WORD num_secs = *(WORD *)(pe + 6);
    WORD opt_size = *(WORD *)(pe + 20);
    if ((size_t)pe_off + 24 + (size_t)opt_size + (size_t)num_secs * 40 > img->size) {
        vmp_image_free(img);
        return 0;
    }

    img->image_base = *(DWORD64 *)(pe + 24 + 24);
    img->size_of_image = *(DWORD *)(pe + 24 + 56);
    img->entry_rva = *(DWORD *)(pe + 24 + 16);
    img->size_of_headers = *(DWORD *)(pe + 24 + 60);

    int dd_base = (img->machine == 0x8664) ? (24 + 112) : (24 + 96);
    img->dd_import_rva = *(DWORD *)(pe + dd_base + 8);
    img->dd_import_size = *(DWORD *)(pe + dd_base + 8 + 4);
    img->dd_iat_rva = *(DWORD *)(pe + dd_base + 8 * 12);
    img->dd_iat_size = *(DWORD *)(pe + dd_base + 8 * 12 + 4);
    img->dd_tls_rva = *(DWORD *)(pe + dd_base + 8 * 9);
    img->dd_tls_size = *(DWORD *)(pe + dd_base + 8 * 9 + 4);

    if (num_secs > MAX_SECTIONS) num_secs = MAX_SECTIONS;
    img->sec_count = 0;
    BYTE *st = pe + 24 + opt_size;
    for (int i = 0; i < num_secs; i++) {
        BYTE *s = st + i * 40;
        VmpSection *vs = &img->secs[img->sec_count];
        memset(vs, 0, sizeof(*vs));
        memcpy(vs->name, s, 8);
        vs->name[8] = '\0';
        vs->vsize = *(DWORD *)(s + 8);
        vs->rva = *(DWORD *)(s + 12);
        vs->raw_size = *(DWORD *)(s + 16);
        vs->raw_ptr = *(DWORD *)(s + 20);
        vs->characteristics = *(DWORD *)(s + 36);
        img->sec_count++;
    }
    return 1;
}

void vmp_image_free(VmpImage *img)
{
    free(img->data);
    img->data = NULL;
    img->size = 0;
}

int vmp_image_imports(VmpImage *img, VmpImportSlot *out, int max)
{
    int count = 0;
    if (!img->dd_import_rva || !img->dd_import_size) return 0;
    if (img->machine != 0x8664 && img->machine != 0x14C) return 0;
    int ptr_size = (img->machine == 0x8664) ? 8 : 4;

    DWORD off = 0;
    if (!vmp_image_rva_to_off(img, img->dd_import_rva, &off)) return 0;

    while (count < max) {
        if ((size_t)off + 20 > img->size) break;
        BYTE *desc = img->data + off;
        DWORD oft = *(DWORD *)(desc + 0);
        DWORD name_rva = *(DWORD *)(desc + 12);
        DWORD ft = *(DWORD *)(desc + 16);
        if (oft == 0 && ft == 0 && name_rva == 0) break;

        char dll[64] = {0};
        if (name_rva) {
            DWORD noff;
            if (vmp_image_rva_to_off(img, name_rva, &noff) && noff + 63 < img->size) {
                memcpy(dll, img->data + noff, 63);
                dll[63] = '\0';
                for (int k = (int)strlen(dll) - 1; k >= 0 && dll[k] == ' '; k--) dll[k] = '\0';
            }
        }

        DWORD thunk_rva = oft ? oft : ft;
        DWORD slot_base = ft ? ft : oft;
        DWORD toff;
        if (!thunk_rva || !vmp_image_rva_to_off(img, thunk_rva, &toff)) {
            off += 20;
            continue;
        }
        DWORD t = 0;
        while (count < max) {
            if ((size_t)toff + (size_t)ptr_size > img->size) break;
            DWORD64 val64 = 0;
            DWORD val32 = 0;
            int is_ord;
            DWORD name_field;
            if (ptr_size == 8) {
                val64 = *(DWORD64 *)(img->data + toff);
                is_ord = (val64 >> 63) != 0;
                name_field = (DWORD)(val64 & 0x7FFFFFFFFFFFFFFFULL);
                if (val64 == 0) break;
            } else {
                val32 = *(DWORD *)(img->data + toff);
                is_ord = (val32 >> 31) != 0;
                name_field = val32 & 0x7FFFFFFF;
                if (val32 == 0) break;
            }

            VmpImportSlot *slot = &out[count];
            memset(slot, 0, sizeof(*slot));
            strncpy(slot->dll, dll, sizeof(slot->dll) - 1);
            slot->slot_rva = slot_base + t * (DWORD)ptr_size;

            if (is_ord) {
                snprintf(slot->func, sizeof(slot->func), "#%u", name_field & 0xFFFF);
                slot->by_ordinal = 1;
            } else {
                DWORD hoff;
                if (name_field && vmp_image_rva_to_off(img, name_field, &hoff) &&
                    hoff + 2 < img->size) {
                    slot->hint = *(WORD *)(img->data + hoff);
                    size_t n = 0;
                    while (hoff + 2 + n < img->size && n < sizeof(slot->func) - 1 &&
                           img->data[hoff + 2 + n] != 0)
                        n++;
                    memcpy(slot->func, img->data + hoff + 2, n);
                    slot->func[n] = '\0';
                } else {
                    snprintf(slot->func, sizeof(slot->func), "rva_0x%X", name_field);
                }
            }
            count++;
            t++;
            toff += ptr_size;
        }
        off += 20;
    }
    return count;
}
