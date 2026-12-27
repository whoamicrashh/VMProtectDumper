


















#include "vm_synth.h"


#define T_IMAGE_BASE   VS_IMAGE_BASE
#define T_SIZE_IMAGE   0x4670000
#define T_TEXT_RVA     0x1000
#define T_RDATA_RVA    0x2000
#define T_IAT_RVA      0x1b92000
#define T_Y_RVA        VS_Y_RVA
#define T_Y_RAW_OFF    VS_Y_RAW_OFF
#define T_Y_RAW_SIZE   VS_Y_RAW_SIZE
#define T_HT_RVA       VS_HT_RVA
#define T_Y_VSIZE      VS_Y_VSIZE
#define T_NJ_RVA       0x46000
#define T_NJ_VSIZE     0x1B4C000

static const BYTE g_default_input[16] = {
    0x5A, 0x37, 0x11, 0x29, 0x63, 0x2F, 0x07, 0x4D,
    0x91, 0x16, 0x72, 0x38, 0xE4, 0x0B, 0x55, 0x2A,
};

#define TABLE_RVA_DISP32  (VS_VMP1_RVA + VS_TABLE_OFF)



static const BYTE g_tail[] = {
    0x0F, 0xB6, 0x06,
    0x48, 0x83, 0xC6, 0x01,
    0x41, 0x8B, 0x84, 0x87,
    (BYTE)(TABLE_RVA_DISP32 & 0xFF),
    (BYTE)((TABLE_RVA_DISP32 >> 8) & 0xFF),
    (BYTE)((TABLE_RVA_DISP32 >> 16) & 0xFF),
    (BYTE)((TABLE_RVA_DISP32 >> 24) & 0xFF),
    0x48, 0x98,
    0x4C, 0x01, 0xF8,
    0xFF, 0xE0,
};

static void emit(BYTE *p, int *pos, const BYTE *src, int n)
{
    memcpy(p + *pos, src, (size_t)n);
    *pos += n;
}

static void emit8(BYTE *p, int *pos, BYTE b) { p[(*pos)++] = b; }

static void emit32(BYTE *p, int *pos, DWORD v)
{
    for (int i = 0; i < 4; i++) p[(*pos)++] = (BYTE)((v >> (8 * i)) & 0xFF);
}

static void emit64(BYTE *p, int *pos, DWORD64 v)
{
    for (int i = 0; i < 8; i++) p[(*pos)++] = (BYTE)((v >> (8 * i)) & 0xFF);
}

static int build_handler(BYTE *slot, int sel, int *tbl_fixup_rva)
{
    int p = 0;
    *tbl_fixup_rva = -1;
    switch (sel) {
    case VS_SEL_PUSH_IMM32:

        emit8(slot, &p, 0x8B); emit8(slot, &p, 0x06);
        emit8(slot, &p, 0x48); emit8(slot, &p, 0x83); emit8(slot, &p, 0xC6); emit8(slot, &p, 0x04);
        emit8(slot, &p, 0x48); emit8(slot, &p, 0x98);
        emit8(slot, &p, 0x48); emit8(slot, &p, 0x83); emit8(slot, &p, 0xEF); emit8(slot, &p, 0x08);
        emit8(slot, &p, 0x48); emit8(slot, &p, 0x89); emit8(slot, &p, 0x07);
        break;
    case VS_SEL_PUSH_CTX:


        emit8(slot, &p, 0x0F); emit8(slot, &p, 0xB6); emit8(slot, &p, 0x0E);
        emit8(slot, &p, 0x48); emit8(slot, &p, 0x83); emit8(slot, &p, 0xC6); emit8(slot, &p, 0x01);
        emit8(slot, &p, 0x49); emit8(slot, &p, 0x8B); emit8(slot, &p, 0x04); emit8(slot, &p, 0xCE);
        emit8(slot, &p, 0x48); emit8(slot, &p, 0x83); emit8(slot, &p, 0xEF); emit8(slot, &p, 0x08);
        emit8(slot, &p, 0x48); emit8(slot, &p, 0x89); emit8(slot, &p, 0x07);
        break;
    case VS_SEL_POP_CTX:


        emit8(slot, &p, 0x0F); emit8(slot, &p, 0xB6); emit8(slot, &p, 0x0E);
        emit8(slot, &p, 0x48); emit8(slot, &p, 0x83); emit8(slot, &p, 0xC6); emit8(slot, &p, 0x01);
        emit8(slot, &p, 0x48); emit8(slot, &p, 0x8B); emit8(slot, &p, 0x07);
        emit8(slot, &p, 0x48); emit8(slot, &p, 0x83); emit8(slot, &p, 0xC7); emit8(slot, &p, 0x08);
        emit8(slot, &p, 0x49); emit8(slot, &p, 0x89); emit8(slot, &p, 0x04); emit8(slot, &p, 0xCE);
        break;
    case VS_SEL_VADD:
        emit8(slot, &p, 0x48); emit8(slot, &p, 0x8B); emit8(slot, &p, 0x07);
        emit8(slot, &p, 0x48); emit8(slot, &p, 0x8B); emit8(slot, &p, 0x4F); emit8(slot, &p, 0x08);
        emit8(slot, &p, 0x48); emit8(slot, &p, 0x01); emit8(slot, &p, 0xC1);
        emit8(slot, &p, 0x48); emit8(slot, &p, 0x89); emit8(slot, &p, 0x4F); emit8(slot, &p, 0x08);
        emit8(slot, &p, 0x48); emit8(slot, &p, 0x83); emit8(slot, &p, 0xC7); emit8(slot, &p, 0x08);
        break;
    case VS_SEL_VXOR:
        emit8(slot, &p, 0x48); emit8(slot, &p, 0x8B); emit8(slot, &p, 0x07);
        emit8(slot, &p, 0x48); emit8(slot, &p, 0x8B); emit8(slot, &p, 0x4F); emit8(slot, &p, 0x08);
        emit8(slot, &p, 0x48); emit8(slot, &p, 0x31); emit8(slot, &p, 0xC1);
        emit8(slot, &p, 0x48); emit8(slot, &p, 0x89); emit8(slot, &p, 0x4F); emit8(slot, &p, 0x08);
        emit8(slot, &p, 0x48); emit8(slot, &p, 0x83); emit8(slot, &p, 0xC7); emit8(slot, &p, 0x08);
        break;
    case VS_SEL_VSUB:
        emit8(slot, &p, 0x48); emit8(slot, &p, 0x8B); emit8(slot, &p, 0x07);
        emit8(slot, &p, 0x48); emit8(slot, &p, 0x8B); emit8(slot, &p, 0x4F); emit8(slot, &p, 0x08);
        emit8(slot, &p, 0x48); emit8(slot, &p, 0x29); emit8(slot, &p, 0xC1);
        emit8(slot, &p, 0x48); emit8(slot, &p, 0x89); emit8(slot, &p, 0x4F); emit8(slot, &p, 0x08);
        emit8(slot, &p, 0x48); emit8(slot, &p, 0x83); emit8(slot, &p, 0xC7); emit8(slot, &p, 0x08);
        break;
    case VS_SEL_VAND:
        emit8(slot, &p, 0x48); emit8(slot, &p, 0x8B); emit8(slot, &p, 0x07);
        emit8(slot, &p, 0x48); emit8(slot, &p, 0x8B); emit8(slot, &p, 0x4F); emit8(slot, &p, 0x08);
        emit8(slot, &p, 0x48); emit8(slot, &p, 0x21); emit8(slot, &p, 0xC1);
        emit8(slot, &p, 0x48); emit8(slot, &p, 0x89); emit8(slot, &p, 0x4F); emit8(slot, &p, 0x08);
        emit8(slot, &p, 0x48); emit8(slot, &p, 0x83); emit8(slot, &p, 0xC7); emit8(slot, &p, 0x08);
        break;
    case VS_SEL_VMUL:
        emit8(slot, &p, 0x48); emit8(slot, &p, 0x8B); emit8(slot, &p, 0x07);
        emit8(slot, &p, 0x48); emit8(slot, &p, 0x8B); emit8(slot, &p, 0x4F); emit8(slot, &p, 0x08);
        emit8(slot, &p, 0x48); emit8(slot, &p, 0x0F); emit8(slot, &p, 0xAF); emit8(slot, &p, 0xC8);
        emit8(slot, &p, 0x48); emit8(slot, &p, 0x89); emit8(slot, &p, 0x4F); emit8(slot, &p, 0x08);
        emit8(slot, &p, 0x48); emit8(slot, &p, 0x83); emit8(slot, &p, 0xC7); emit8(slot, &p, 0x08);
        break;
    case VS_SEL_LOAD8:
        emit8(slot, &p, 0x48); emit8(slot, &p, 0x8B); emit8(slot, &p, 0x07);
        emit8(slot, &p, 0x48); emit8(slot, &p, 0x83); emit8(slot, &p, 0xC7); emit8(slot, &p, 0x08);
        emit8(slot, &p, 0x48); emit8(slot, &p, 0x0F); emit8(slot, &p, 0xB6); emit8(slot, &p, 0x00);
        emit8(slot, &p, 0x48); emit8(slot, &p, 0x83); emit8(slot, &p, 0xEF); emit8(slot, &p, 0x08);
        emit8(slot, &p, 0x48); emit8(slot, &p, 0x89); emit8(slot, &p, 0x07);
        break;
    case VS_SEL_STORE64:
        emit8(slot, &p, 0x48); emit8(slot, &p, 0x8B); emit8(slot, &p, 0x07);
        emit8(slot, &p, 0x48); emit8(slot, &p, 0x8B); emit8(slot, &p, 0x4F); emit8(slot, &p, 0x08);
        emit8(slot, &p, 0x48); emit8(slot, &p, 0x83); emit8(slot, &p, 0xC7); emit8(slot, &p, 0x10);
        emit8(slot, &p, 0x48); emit8(slot, &p, 0x89); emit8(slot, &p, 0x01);
        break;
    case VS_SEL_VCMP:
        emit8(slot, &p, 0x48); emit8(slot, &p, 0x8B); emit8(slot, &p, 0x07);
        emit8(slot, &p, 0x48); emit8(slot, &p, 0x8B); emit8(slot, &p, 0x4F); emit8(slot, &p, 0x08);
        emit8(slot, &p, 0x48); emit8(slot, &p, 0x83); emit8(slot, &p, 0xC7); emit8(slot, &p, 0x10);
        emit8(slot, &p, 0x48); emit8(slot, &p, 0x39); emit8(slot, &p, 0xC1);
        emit8(slot, &p, 0x0F); emit8(slot, &p, 0x94); emit8(slot, &p, 0xC0);
        emit8(slot, &p, 0x41); emit8(slot, &p, 0x88); emit8(slot, &p, 0x86);
        emit8(slot, &p, 0x00); emit8(slot, &p, 0x01); emit8(slot, &p, 0x00); emit8(slot, &p, 0x00);
        emit8(slot, &p, 0x0F); emit8(slot, &p, 0x9C); emit8(slot, &p, 0xC0);
        emit8(slot, &p, 0x41); emit8(slot, &p, 0x88); emit8(slot, &p, 0x86);
        emit8(slot, &p, 0x01); emit8(slot, &p, 0x01); emit8(slot, &p, 0x00); emit8(slot, &p, 0x00);
        break;
    case VS_SEL_BRANCH_NE:
    case VS_SEL_BRANCH_LT: {
        BYTE f3 = (sel == VS_SEL_BRANCH_NE) ? 0x00 : 0x01;
        emit8(slot, &p, 0x8B); emit8(slot, &p, 0x06);
        emit8(slot, &p, 0x48); emit8(slot, &p, 0x83); emit8(slot, &p, 0xC6); emit8(slot, &p, 0x04);
        emit8(slot, &p, 0x41); emit8(slot, &p, 0x0F); emit8(slot, &p, 0xB6);
        emit8(slot, &p, 0x8E);
        emit8(slot, &p, f3); emit8(slot, &p, 0x01); emit8(slot, &p, 0x00); emit8(slot, &p, 0x00);
        emit8(slot, &p, 0x84); emit8(slot, &p, 0xC9);
        emit8(slot, &p, 0x75); emit8(slot, &p, 0x06);
        emit8(slot, &p, 0x48); emit8(slot, &p, 0x63); emit8(slot, &p, 0xF0);
        emit8(slot, &p, 0x4C); emit8(slot, &p, 0x01); emit8(slot, &p, 0xFE);
        break;
    }
    case VS_SEL_BRANCH_JMP:
        emit8(slot, &p, 0x8B); emit8(slot, &p, 0x06);
        emit8(slot, &p, 0x48); emit8(slot, &p, 0x83); emit8(slot, &p, 0xC6); emit8(slot, &p, 0x04);
        emit8(slot, &p, 0x48); emit8(slot, &p, 0x63); emit8(slot, &p, 0xF0);
        emit8(slot, &p, 0x4C); emit8(slot, &p, 0x01); emit8(slot, &p, 0xFE);
        break;
    case VS_SEL_VCALL:
        emit8(slot, &p, 0x48); emit8(slot, &p, 0x8B); emit8(slot, &p, 0x07);
        emit8(slot, &p, 0x48); emit8(slot, &p, 0x83); emit8(slot, &p, 0xC7); emit8(slot, &p, 0x08);
        emit8(slot, &p, 0xFF); emit8(slot, &p, 0xD0);
        break;
    case VS_SEL_ADD_VSP:
        emit8(slot, &p, 0x48); emit8(slot, &p, 0x0F); emit8(slot, &p, 0xBE); emit8(slot, &p, 0x06);
        emit8(slot, &p, 0x48); emit8(slot, &p, 0x83); emit8(slot, &p, 0xC6); emit8(slot, &p, 0x01);
        emit8(slot, &p, 0x48); emit8(slot, &p, 0x01); emit8(slot, &p, 0xC7);
        break;
    case VS_SEL_VMEXIT:
        emit8(slot, &p, 0x49); emit8(slot, &p, 0x8B); emit8(slot, &p, 0x66); emit8(slot, &p, 0x78);
        emit8(slot, &p, 0x5E);
        emit8(slot, &p, 0x5F);
        emit8(slot, &p, 0x41); emit8(slot, &p, 0x5E);
        emit8(slot, &p, 0x41); emit8(slot, &p, 0x5F);
        emit8(slot, &p, 0xC3);
        return p;
    default:
        return 0;
    }
    emit(slot, &p, g_tail, (int)sizeof(g_tail));
    return p;
}



typedef struct {
    BYTE *buf;
    int pos;
    struct { int at; int label; } fix[64];
    int fix_count;
    struct { int label; DWORD rva; } labels[32];
    int label_count;
} Bc;

static void bc_sel(Bc *b, BYTE sel) { b->buf[b->pos++] = sel; }

static void bc_imm32(Bc *b, DWORD v)
{
    for (int i = 0; i < 4; i++) b->buf[b->pos++] = (BYTE)((v >> (8 * i)) & 0xFF);
}

static void bc_imm8(Bc *b, BYTE v) { b->buf[b->pos++] = v; }

static void bc_label(Bc *b, int label)
{
    for (int i = 0; i < b->label_count; i++)
        if (b->labels[i].label == label) return;
    b->labels[b->label_count].label = label;
    b->labels[b->label_count].rva =
        (DWORD)(VS_VMP1_RVA + VS_BYTECODE_OFF + b->pos);
    b->label_count++;
}

static void bc_branch(Bc *b, BYTE sel, int label)
{
    bc_sel(b, sel);
    b->fix[b->fix_count].at = b->pos;
    b->fix[b->fix_count].label = label;
    b->fix_count++;
    bc_imm32(b, 0);
}

static void bc_fixup(Bc *b)
{
    for (int i = 0; i < b->fix_count; i++) {
        DWORD rva = 0;
        for (int k = 0; k < b->label_count; k++)
            if (b->labels[k].label == b->fix[i].label) { rva = b->labels[k].rva; break; }
        for (int j = 0; j < 4; j++)
            b->buf[b->fix[i].at + j] = (BYTE)((rva >> (8 * j)) & 0xFF);
    }
}

static void wr64(BYTE *p, unsigned long long v)
{
    for (int i = 0; i < 8; i++) p[i] = (BYTE)((v >> (8 * i)) & 0xFF);
}

static void wr32(BYTE *p, DWORD v)
{
    for (int i = 0; i < 4; i++) p[i] = (BYTE)((v >> (8 * i)) & 0xFF);
}

static void wr16(BYTE *p, WORD v)
{
    p[0] = (BYTE)(v & 0xFF);
    p[1] = (BYTE)((v >> 8) & 0xFF);
}

static void put_section(BYTE *st, int idx, const char *name, DWORD rva,
                        DWORD vsize, DWORD rawsize, DWORD rawptr, DWORD chars)
{
    BYTE *s = st + idx * 40;
    memset(s, 0, 40);
    memcpy(s, name, strlen(name));
    wr32(s + 8, vsize);
    wr32(s + 12, rva);
    wr32(s + 16, rawsize);
    wr32(s + 20, rawptr);
    wr32(s + 36, chars);
}

static void build_headers(BYTE *img)
{
    memset(img, 0, 0x1000);
    img[0] = 'M';
    img[1] = 'Z';
    wr32(img + 0x3C, 0x80);
    BYTE *pe = img + 0x80;
    pe[0] = 'P'; pe[1] = 'E'; pe[2] = 0; pe[3] = 0;
    wr16(pe + 4, 0x8664);
    wr16(pe + 6, 14);
    wr16(pe + 20, 240);
    BYTE *oh = pe + 24;
    wr16(oh, 0x20B);
    wr32(oh + 16, T_TEXT_RVA);
    wr64(oh + 24, T_IMAGE_BASE);
    wr32(oh + 32, 0x1000);
    wr32(oh + 36, 0x1000);
    wr32(oh + 56, T_SIZE_IMAGE);
    wr32(oh + 60, 0x1000);
    wr16(oh + 68, 3);
    wr32(oh + 108, 16);

    BYTE *dd = oh + 112;
    wr32(dd + 8, 0x2000);
    wr32(dd + 8 + 4, 0x78);
    wr32(dd + 9 * 8, 0x2200);
    wr32(dd + 9 * 8 + 4, 0x28);
    wr32(dd + 12 * 8, T_IAT_RVA);
    wr32(dd + 12 * 8 + 4, 0x58);

    BYTE *st = oh + 240;
    put_section(st, 0, ".text", 0x1000, 0x1000, 0x1000, 0x1000, 0x60000020);
    put_section(st, 1, ".rdata", 0x2000, 0x1000, 0x1000, 0x2000, 0x40000040);
    put_section(st, 2, ".data", 0x3000, 0x1000, 0, 0, 0xC0000040);
    put_section(st, 3, ".pdata", 0x4000, 0x1000, 0, 0, 0x40000040);
    put_section(st, 4, ".rsrc", 0x5000, 0x1000, 0, 0, 0x40000040);
    put_section(st, 5, ".reloc", 0x6000, 0x1000, 0, 0, 0x42000040);
    put_section(st, 6, ".CRT", 0x7000, 0x1000, 0, 0, 0xC0000040);
    put_section(st, 7, ".tls", 0x8000, 0x1000, 0, 0, 0xC0000040);
    put_section(st, 8, ".idata", 0x9000, 0x1000, 0, 0, 0xC0000040);
    put_section(st, 9, ".didat", 0xA000, 0x1000, 0, 0, 0xC0000040);
    put_section(st, 10, ".debug", 0xB000, 0x1000, 0, 0, 0x42000040);
    put_section(st, 11, ".n!J", T_NJ_RVA, T_NJ_VSIZE, 0, 0, 0x60000020);
    put_section(st, 12, ".~u>", T_IAT_RVA, 0x1000, 0, 0, 0xC0000040);
    put_section(st, 13, ".vmp1", VS_VMP1_RVA, VS_VMP1_VSIZE,
                VS_VMP1_RAW_SIZE, VS_VMP1_RAW_OFF, 0x60000020);
    put_section(st, 14, ".#Y@", T_Y_RVA, T_Y_VSIZE, T_Y_RAW_SIZE, T_Y_RAW_OFF, 0x60000020);
    wr16(pe + 6, 15);
}

static void build_text(BYTE *text)
{
    memset(text, 0, 0x1000);
    text[0x00] = 0x48; text[0x01] = 0x31; text[0x02] = 0xC9;
    text[0x03] = 0x89; text[0x04] = 0xC8;
    text[0x05] = 0x35; wr32(text + 6, 0x5A5A);
    text[0x0A] = 0x05; wr32(text + 0x0B, 0x33CC);
    text[0x0F] = 0xFF; text[0x10] = 0xC1;
    text[0x11] = 0x81; text[0x12] = 0xF9; wr32(text + 0x13, 30000);
    text[0x17] = 0x7C; text[0x18] = 0xEA;
    text[0x19] = 0xFF; text[0x1A] = 0x15;
    wr32(text + 0x1B, T_IAT_RVA - (T_TEXT_RVA + 0x1F));

    text[0x1F] = 0xE8;
    wr32(text + 0x20,
        (DWORD)(VS_VMP1_RVA + VS_ENTRY_OFF - (T_TEXT_RVA + 0x1F + 5)));
    text[0x24] = 0x31; text[0x25] = 0xC0;
    text[0x26] = 0xC3;

    int p = 0x40;
    text[p++] = 0x48; text[p++] = 0xB8;
    DWORD64 cnt = VS_VMP1_BASE + VS_CALLCNT_OFF;
    for (int i = 0; i < 8; i++) text[p++] = (BYTE)((cnt >> (8 * i)) & 0xFF);
    text[p++] = 0xFE; text[p++] = 0x00;
    text[p++] = 0xC3;
}

static void build_rdata(BYTE *rdata)
{
    memset(rdata, 0, 0x1000);

    strcpy((char *)rdata + 0x80, "kernel32.dll");
    strcpy((char *)rdata + 0xA0, "user32.dll");
    strcpy((char *)rdata + 0xC0, "msvcrt.dll");

    struct { DWORD rva; WORD hint; const char *name; } names[] = {
        {0xE0, 2, "CreateFileW"},
        {0x100, 4, "WriteFile"},
        {0x120, 6, "CloseHandle"},
        {0x140, 1, "CreateWindowExW"},
        {0x160, 3, "___lc_codepage_func"},
    };
    for (int i = 0; i < 5; i++) {
        BYTE *hn = rdata + names[i].rva;
        wr16(hn, names[i].hint);
        strcpy((char *)hn + 2, names[i].name);
    }

    struct { DWORD int_rva; DWORD name_rva; DWORD ft_rva; DWORD thunk_rva; } descs[5] = {
        {0x180, 0x80, 0x1b92000, 0xE0},
        {0x190, 0x80, 0x1b92010, 0x100},
        {0x1A0, 0x80, 0x1b92020, 0x120},
        {0x1B0, 0xA0, 0x1b92030, 0x140},
        {0x1C0, 0xC0, 0x1b92040, 0x160},
    };
    for (int i = 0; i < 5; i++) {
        BYTE *d = rdata + i * 20;
        wr32(d + 0, 0x2000 + descs[i].int_rva);
        wr32(d + 12, 0x2000 + descs[i].name_rva);
        wr32(d + 16, descs[i].ft_rva);
        BYTE *t = rdata + descs[i].int_rva;
        wr64(t, 0x2000 + descs[i].thunk_rva);
        wr64(t + 8, 0);
    }

    BYTE *tls = rdata + 0x200;
    wr64(tls + 0, 0);
    wr64(tls + 8, 0);
    wr64(tls + 16, T_IMAGE_BASE + 0x3000);
    wr64(tls + 24, T_IMAGE_BASE + 0x2290);
    wr64(rdata + 0x290, T_IMAGE_BASE + T_TEXT_RVA + 0x40);
    wr64(rdata + 0x298, 0);
}

static unsigned long long lcg_next(unsigned long long *s)
{
    *s = *s * 6364136223846793005ULL + 1442695040888963407ULL;
    return *s >> 33;
}

static void build_handler_table(BYTE *p)
{
    DWORD uniq[451];
    int n = 0;

    unsigned long long s = 0x31337;
    while (n < 377) {
        DWORD v = T_NJ_RVA + (DWORD)(lcg_next(&s) % T_NJ_VSIZE);
        v &= ~3u;
        int dup = 0;
        for (int i = 0; i < n; i++)
            if (uniq[i] == v) { dup = 1; break; }
        if (!dup) uniq[n++] = v;
    }
    while (n < 377 + 30) {
        DWORD v = 0x1000 + (DWORD)(lcg_next(&s) % 0x44000);
        v &= ~3u;
        if (v < 0x1000) continue;
        int dup = 0;
        for (int i = 0; i < n; i++)
            if (uniq[i] == v) { dup = 1; break; }
        if (!dup) uniq[n++] = v;
    }
    while (n < 451) {
        DWORD v = 0x1b93000 + (DWORD)(lcg_next(&s) % 0x2AC0000);
        v &= ~3u;
        int dup = 0;
        for (int i = 0; i < n; i++)
            if (uniq[i] == v) { dup = 1; break; }
        if (!dup) uniq[n++] = v;
    }

    for (int i = 0; i < 451; i++)
        wr32(p + i * 4, uniq[i]);
    for (int i = 451; i < 607; i++)
        wr32(p + i * 4, uniq[(i * 7) % 451]);
    for (int i = 607; i < 640; i++)
        wr32(p + i * 4, 0);
}

int vs_build_target(const char *out_path, const BYTE input[16])
{
    if (!input) input = g_default_input;
    long fsize = (long)T_Y_RAW_OFF + T_Y_RAW_SIZE;
    BYTE *img = (BYTE *)malloc(fsize);
    if (!img) { printf("[-] out of memory\n"); exit(2); }

    build_headers(img);
    build_text(img + 0x1000);
    build_rdata(img + 0x2000);

    unsigned long long s = 0x5EED;
    for (long i = T_Y_RAW_OFF; i < fsize; i++)
        img[i] = (BYTE)(lcg_next(&s) >> 23);

    build_handler_table(img + T_Y_RAW_OFF + (T_HT_RVA - T_Y_RVA));

    vs_build_vm(img, input);

    FILE *f = fopen(out_path, "wb");
    if (!f) { free(img); return 0; }
    fwrite(img, 1, fsize, f);
    fclose(f);
    free(img);
    return 1;
}


DWORD64 vs_expected_result_for(const BYTE input[16])
{


    DWORD64 acc = 0;
    for (int i = 1; i != 16; i++) {
        acc = (acc * 31ULL) + (DWORD64)input[i - 1];
    }
    if (input[0] & 1) acc ^= 0xF00DULL;
    else acc += 0xBEEFULL;
    return acc;
}

DWORD64 vs_expected_result(const BYTE input[16])
{
    return vs_expected_result_for(input);
}

DWORD64 vs_bytecode_va(void) { return VS_VMP1_BASE + VS_BYTECODE_OFF; }
DWORD64 vs_input_va(void) { return VS_VMP1_BASE + VS_INPUT_OFF; }
DWORD64 vs_output_va(void) { return VS_VMP1_BASE + VS_OUTPUT_OFF; }

void vs_build_vm(BYTE *img, const BYTE input[16])
{

    BYTE *v = img + VS_VMP1_RAW_OFF;



    unsigned long long s = 0xBEEF5EEDULL;
    for (int i = 0; i < VS_VMP1_RAW_SIZE; i++) {
        s = s * 6364136223846793005ULL + 1442695040888963407ULL;
        v[i] = (BYTE)(0x40 | ((s >> 33) & 0x3F));
    }


    memcpy(v + VS_INPUT_OFF, input, 16);
    memset(v + VS_OUTPUT_OFF, 0, 16);


    static const int handlers[VS_N_HANDLERS] = {
        VS_SEL_PUSH_IMM32, VS_SEL_PUSH_CTX, VS_SEL_POP_CTX, VS_SEL_VADD,
        VS_SEL_VXOR, VS_SEL_VSUB, VS_SEL_VAND, VS_SEL_VMUL, VS_SEL_LOAD8,
        VS_SEL_STORE64, VS_SEL_VCMP, VS_SEL_BRANCH_NE, VS_SEL_BRANCH_LT,
        VS_SEL_BRANCH_JMP, VS_SEL_VCALL, VS_SEL_ADD_VSP, VS_SEL_VMEXIT,
    };
    for (int i = 0; i < VS_N_HANDLERS; i++) {
        int slot = handlers[i];
        BYTE *hbuf = v + VS_HANDLERS_OFF + slot * 0x100;
        int tbl_dummy;
        build_handler(hbuf, slot, &tbl_dummy);
    }


    memset(v + VS_TABLE_OFF, 0, VS_TABLE_ENTRIES * 4);
    for (int i = 0; i < VS_N_HANDLERS; i++) {
        int slot = handlers[i];
        DWORD rva = (DWORD)(VS_VMP1_RVA + VS_HANDLERS_OFF + slot * 0x100);
        for (int j = 0; j < 4; j++)
            v[VS_TABLE_OFF + 4 * slot + j] = (BYTE)((rva >> (8 * j)) & 0xFF);
    }


    {
        BYTE *e = v + VS_ENTRY_OFF;
        int p = 0;
        emit8(e, &p, 0x41); emit8(e, &p, 0x57);
        emit8(e, &p, 0x41); emit8(e, &p, 0x56);
        emit8(e, &p, 0x57);
        emit8(e, &p, 0x56);
        emit8(e, &p, 0x48); emit8(e, &p, 0xBE);
        emit64(e, &p, VS_VMP1_BASE + VS_BYTECODE_OFF);
        emit8(e, &p, 0x48); emit8(e, &p, 0xBF);
        emit64(e, &p, VS_VMP1_BASE + VS_VSTACK_TOP_OFF);
        emit8(e, &p, 0x49); emit8(e, &p, 0xBE);
        emit64(e, &p, VS_VMP1_BASE + VS_CTX_OFF);
        emit8(e, &p, 0x49); emit8(e, &p, 0xBF);
        emit64(e, &p, VS_IMAGE_BASE);
        emit8(e, &p, 0x49); emit8(e, &p, 0x89); emit8(e, &p, 0x66); emit8(e, &p, 0x78);
        emit8(e, &p, 0x4D); emit8(e, &p, 0x89); emit8(e, &p, 0x7E); emit8(e, &p, 0x70);
        emit(e, &p, g_tail, (int)sizeof(g_tail));
    }


    {
        Bc b;
        memset(&b, 0, sizeof(b));
        b.buf = v + VS_BYTECODE_OFF;

        DWORD in_rva = (DWORD)(VS_VMP1_RVA + VS_INPUT_OFF);
        DWORD out_rva = (DWORD)(VS_VMP1_RVA + VS_OUTPUT_OFF);
        DWORD stub_rva = 0x1040;

        enum { L_LOOP = 1, L_BODY, L_END, L_ODD, L_FIN };


        bc_sel(&b, VS_SEL_PUSH_IMM32); bc_imm32(&b, 0);
        bc_sel(&b, VS_SEL_POP_CTX);    bc_imm8(&b, 0);

        bc_sel(&b, VS_SEL_PUSH_IMM32); bc_imm32(&b, 1);
        bc_sel(&b, VS_SEL_POP_CTX);    bc_imm8(&b, 1);

        bc_label(&b, L_LOOP);
        bc_sel(&b, VS_SEL_PUSH_CTX);  bc_imm8(&b, 1);
        bc_sel(&b, VS_SEL_PUSH_IMM32); bc_imm32(&b, 16);
        bc_sel(&b, VS_SEL_VCMP);
        bc_branch(&b, VS_SEL_BRANCH_NE, L_BODY);
        bc_branch(&b, VS_SEL_BRANCH_JMP, L_END);

        bc_label(&b, L_BODY);

        bc_sel(&b, VS_SEL_PUSH_IMM32); bc_imm32(&b, 31);
        bc_sel(&b, VS_SEL_PUSH_CTX);   bc_imm8(&b, 0);
        bc_sel(&b, VS_SEL_VMUL);
        bc_sel(&b, VS_SEL_PUSH_CTX);   bc_imm8(&b, 14);
        bc_sel(&b, VS_SEL_PUSH_IMM32); bc_imm32(&b, in_rva);
        bc_sel(&b, VS_SEL_VADD);
        bc_sel(&b, VS_SEL_PUSH_CTX);   bc_imm8(&b, 1);
        bc_sel(&b, VS_SEL_PUSH_IMM32); bc_imm32(&b, 1);
        bc_sel(&b, VS_SEL_VSUB);
        bc_sel(&b, VS_SEL_VADD);
        bc_sel(&b, VS_SEL_LOAD8);
        bc_sel(&b, VS_SEL_VADD);
        bc_sel(&b, VS_SEL_POP_CTX);    bc_imm8(&b, 0);

        bc_sel(&b, VS_SEL_PUSH_CTX);   bc_imm8(&b, 1);
        bc_sel(&b, VS_SEL_PUSH_IMM32); bc_imm32(&b, 1);
        bc_sel(&b, VS_SEL_VADD);
        bc_sel(&b, VS_SEL_POP_CTX);    bc_imm8(&b, 1);
        bc_branch(&b, VS_SEL_BRANCH_JMP, L_LOOP);

        bc_label(&b, L_END);

        bc_sel(&b, VS_SEL_PUSH_CTX);   bc_imm8(&b, 14);
        bc_sel(&b, VS_SEL_PUSH_IMM32); bc_imm32(&b, in_rva);
        bc_sel(&b, VS_SEL_VADD);
        bc_sel(&b, VS_SEL_LOAD8);
        bc_sel(&b, VS_SEL_PUSH_IMM32); bc_imm32(&b, 1);
        bc_sel(&b, VS_SEL_VAND);
        bc_sel(&b, VS_SEL_PUSH_IMM32); bc_imm32(&b, 0);
        bc_sel(&b, VS_SEL_VCMP);
        bc_branch(&b, VS_SEL_BRANCH_NE, L_ODD);
        bc_sel(&b, VS_SEL_PUSH_CTX);   bc_imm8(&b, 0);
        bc_sel(&b, VS_SEL_PUSH_IMM32); bc_imm32(&b, 0xBEEF);
        bc_sel(&b, VS_SEL_VADD);
        bc_sel(&b, VS_SEL_POP_CTX);    bc_imm8(&b, 0);
        bc_branch(&b, VS_SEL_BRANCH_JMP, L_FIN);

        bc_label(&b, L_ODD);
        bc_sel(&b, VS_SEL_PUSH_CTX);   bc_imm8(&b, 0);
        bc_sel(&b, VS_SEL_PUSH_IMM32); bc_imm32(&b, 0xF00D);
        bc_sel(&b, VS_SEL_VXOR);
        bc_sel(&b, VS_SEL_POP_CTX);    bc_imm8(&b, 0);

        bc_label(&b, L_FIN);
        bc_sel(&b, VS_SEL_PUSH_CTX);   bc_imm8(&b, 14);
        bc_sel(&b, VS_SEL_PUSH_IMM32); bc_imm32(&b, out_rva);
        bc_sel(&b, VS_SEL_VADD);
        bc_sel(&b, VS_SEL_PUSH_CTX);   bc_imm8(&b, 0);
        bc_sel(&b, VS_SEL_STORE64);
        bc_sel(&b, VS_SEL_PUSH_CTX);   bc_imm8(&b, 14);
        bc_sel(&b, VS_SEL_PUSH_IMM32); bc_imm32(&b, stub_rva);
        bc_sel(&b, VS_SEL_VADD);
        bc_sel(&b, VS_SEL_VCALL);
        bc_sel(&b, VS_SEL_VMEXIT);

        bc_fixup(&b);
    }
}
