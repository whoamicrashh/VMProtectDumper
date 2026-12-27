#include "vmpdevirt.h"

void vj_escape(FILE *f, const char *s)
{
    while (*s) {
        if (*s == '"') fprintf(f, "\\\"");
        else if (*s == '\\') fprintf(f, "\\\\");
        else if ((unsigned char)*s == '\n') fprintf(f, "\\n");
        else if ((unsigned char)*s == '\r') fprintf(f, "\\r");
        else if ((unsigned char)*s == '\t') fprintf(f, "\\t");
        else if ((unsigned char)*s < 0x20) fprintf(f, "\\u%04X", (unsigned char)*s);
        else fputc(*s, f);
        s++;
    }
}

#define VJ_BLOCK_SIZE 8192

typedef struct VjBlock {
    struct VjBlock *next;
    size_t used;
    size_t cap;
} VjBlock;

typedef struct {
    const char *p;
    const char *end;
    VjBlock *blocks;
    VjBlock *cur;
    int depth;
} VjCtx;

static void *vj_alloc(VjCtx *c, size_t n)
{
    n = (n + 15) & ~(size_t)15;
    if (c->cur && c->cur->used + n <= c->cur->cap) {
        void *r = (char *)(c->cur + 1) + c->cur->used;
        c->cur->used += n;
        return r;
    }
    size_t bcap = (n > VJ_BLOCK_SIZE) ? n : VJ_BLOCK_SIZE;
    VjBlock *b = (VjBlock *)malloc(sizeof(VjBlock) + bcap);
    if (!b) return NULL;
    b->next = c->blocks;
    b->used = 0;
    b->cap = bcap;
    c->blocks = b;
    c->cur = b;
    void *r = (char *)(b + 1) + b->used;
    b->used += n;
    return r;
}

static VjNode *vj_new(VjCtx *c, VjType t)
{
    VjNode *n = (VjNode *)vj_alloc(c, sizeof(VjNode));
    if (!n) return NULL;
    memset(n, 0, sizeof(*n));
    n->type = t;
    return n;
}

static void vj_skip_ws(VjCtx *c)
{
    while (c->p < c->end) {
        char ch = *c->p;
        if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') c->p++;
        else break;
    }
}

static int vj_hex4(VjCtx *c, unsigned *out)
{
    unsigned v = 0;
    if (c->end - c->p < 4) return 0;
    for (int i = 0; i < 4; i++) {
        char ch = c->p[i];
        v <<= 4;
        if (ch >= '0' && ch <= '9') v |= (unsigned)(ch - '0');
        else if (ch >= 'a' && ch <= 'f') v |= (unsigned)(ch - 'a' + 10);
        else if (ch >= 'A' && ch <= 'F') v |= (unsigned)(ch - 'A' + 10);
        else return 0;
    }
    c->p += 4;
    *out = v;
    return 1;
}

static int vj_emit_utf8(char *dst, size_t *len, unsigned cp)
{
    if (cp < 0x80) {
        dst[(*len)++] = (char)cp;
    } else if (cp < 0x800) {
        dst[(*len)++] = (char)(0xC0 | (cp >> 6));
        dst[(*len)++] = (char)(0x80 | (cp & 0x3F));
    } else {
        dst[(*len)++] = (char)(0xE0 | (cp >> 12));
        dst[(*len)++] = (char)(0x80 | ((cp >> 6) & 0x3F));
        dst[(*len)++] = (char)(0x80 | (cp & 0x3F));
    }
    return 1;
}

static char *vj_parse_string_raw(VjCtx *c)
{
    if (c->p >= c->end || *c->p != '"') return NULL;
    c->p++;
    size_t cap = 64;
    size_t len = 0;
    char *out = (char *)malloc(cap);
    if (!out) return NULL;
    while (c->p < c->end && *c->p != '"') {
        if (len + 8 >= cap) {
            cap *= 2;
            char *nb = (char *)realloc(out, cap);
            if (!nb) { free(out); return NULL; }
            out = nb;
        }
        unsigned ch = (unsigned char)*c->p;
        if (ch == '\\') {
            c->p++;
            if (c->p >= c->end) { free(out); return NULL; }
            char esc = *c->p++;
            switch (esc) {
            case '"': out[len++] = '"'; break;
            case '\\': out[len++] = '\\'; break;
            case '/': out[len++] = '/'; break;
            case 'b': out[len++] = '\b'; break;
            case 'f': out[len++] = '\f'; break;
            case 'n': out[len++] = '\n'; break;
            case 'r': out[len++] = '\r'; break;
            case 't': out[len++] = '\t'; break;
            case 'u': {
                unsigned cp = 0;
                if (!vj_hex4(c, &cp)) { free(out); return NULL; }
                vj_emit_utf8(out, &len, cp);
                break;
            }
            default: free(out); return NULL;
            }
        } else {
            c->p++;
            out[len++] = (char)ch;
        }
    }
    if (c->p >= c->end) { free(out); return NULL; }
    c->p++;
    out[len] = '\0';
    char *keep = (char *)vj_alloc(c, len + 1);
    if (!keep) { free(out); return NULL; }
    memcpy(keep, out, len + 1);
    free(out);
    return keep;
}

static VjNode *vj_parse_value(VjCtx *c);

static VjNode *vj_parse_object(VjCtx *c)
{
    VjNode *obj = vj_new(c, VJ_OBJ);
    if (!obj) return NULL;
    c->p++;
    vj_skip_ws(c);
    if (c->p < c->end && *c->p == '}') { c->p++; return obj; }
    VjNode *last = NULL;
    for (;;) {
        vj_skip_ws(c);
        char *key = vj_parse_string_raw(c);
        if (!key) return NULL;
        vj_skip_ws(c);
        if (c->p >= c->end || *c->p != ':') return NULL;
        c->p++;
        VjNode *val = vj_parse_value(c);
        if (!val) return NULL;
        val->key = key;
        if (last) last->next = val;
        else obj->child = val;
        last = val;
        vj_skip_ws(c);
        if (c->p < c->end && *c->p == ',') { c->p++; continue; }
        if (c->p < c->end && *c->p == '}') { c->p++; return obj; }
        return NULL;
    }
}

static VjNode *vj_parse_array(VjCtx *c)
{
    VjNode *arr = vj_new(c, VJ_ARR);
    if (!arr) return NULL;
    c->p++;
    vj_skip_ws(c);
    if (c->p < c->end && *c->p == ']') { c->p++; return arr; }
    VjNode *last = NULL;
    for (;;) {
        VjNode *val = vj_parse_value(c);
        if (!val) return NULL;
        if (last) last->next = val;
        else arr->child = val;
        last = val;
        vj_skip_ws(c);
        if (c->p < c->end && *c->p == ',') { c->p++; continue; }
        if (c->p < c->end && *c->p == ']') { c->p++; return arr; }
        return NULL;
    }
}

static VjNode *vj_parse_value(VjCtx *c)
{
    if (c->depth > 64) return NULL;
    vj_skip_ws(c);
    if (c->p >= c->end) return NULL;
    char ch = *c->p;
    if (ch == '{') { c->depth++; VjNode *r = vj_parse_object(c); c->depth--; return r; }
    if (ch == '[') { c->depth++; VjNode *r = vj_parse_array(c); c->depth--; return r; }
    if (ch == '"') {
        VjNode *n = vj_new(c, VJ_STR);
        if (!n) return NULL;
        n->str = vj_parse_string_raw(c);
        return n->str ? n : NULL;
    }
    if (c->end - c->p >= 4 && memcmp(c->p, "null", 4) == 0) {
        c->p += 4;
        return vj_new(c, VJ_NULL);
    }
    if (c->end - c->p >= 4 && memcmp(c->p, "true", 4) == 0) {
        c->p += 4;
        VjNode *n = vj_new(c, VJ_BOOL);
        if (!n) return NULL;
        n->num = 1;
        return n;
    }
    if (c->end - c->p >= 5 && memcmp(c->p, "false", 5) == 0) {
        c->p += 5;
        return vj_new(c, VJ_BOOL);
    }
    if (ch == '-' || (ch >= '0' && ch <= '9')) {
        char buf[64];
        size_t n = 0;
        while (c->p < c->end && n < sizeof(buf) - 1) {
            char d = *c->p;
            if ((d >= '0' && d <= '9') || d == '-' || d == '+' || d == '.' ||
                d == 'e' || d == 'E') {
                buf[n++] = d;
                c->p++;
            } else break;
        }
        buf[n] = '\0';
        VjNode *node = vj_new(c, VJ_NUM);
        if (!node) return NULL;
        node->num = strtod(buf, NULL);
        return node;
    }
    return NULL;
}

static void vj_free_blocks(VjBlock *b)
{
    while (b) {
        VjBlock *n = b->next;
        free(b);
        b = n;
    }
}

VjNode *vj_parse_buf(const char *buf, size_t len)
{
    VjCtx c;
    memset(&c, 0, sizeof(c));
    c.p = buf;
    c.end = buf + len;
    if (len >= 3 && (unsigned char)buf[0] == 0xEF && (unsigned char)buf[1] == 0xBB &&
        (unsigned char)buf[2] == 0xBF)
        c.p += 3;
    VjNode *root = vj_parse_value(&c);
    if (!root) {
        vj_free_blocks(c.blocks);
        return NULL;
    }
    root->arena = c.blocks;
    return root;
}

VjNode *vj_parse_file(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz <= 0 || sz > 64 * 1024 * 1024) { fclose(f); return NULL; }
    char *buf = (char *)malloc((size_t)sz);
    if (!buf) { fclose(f); return NULL; }
    size_t rd = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    if (rd != (size_t)sz) { free(buf); return NULL; }
    VjNode *n = vj_parse_buf(buf, rd);
    free(buf);
    return n;
}

void vj_free(VjNode *n)
{
    if (!n) return;
    vj_free_blocks((VjBlock *)n->arena);
}

VjNode *vj_get(VjNode *obj, const char *key)
{
    if (!obj || obj->type != VJ_OBJ) return NULL;
    for (VjNode *c = obj->child; c; c = c->next)
        if (c->key && strcmp(c->key, key) == 0) return c;
    return NULL;
}

VjNode *vj_index(VjNode *arr, int idx)
{
    if (!arr || arr->type != VJ_ARR) return NULL;
    int i = 0;
    for (VjNode *c = arr->child; c; c = c->next, i++)
        if (i == idx) return c;
    return NULL;
}

int vj_len(VjNode *arr)
{
    if (!arr || arr->type != VJ_ARR) return 0;
    int n = 0;
    for (VjNode *c = arr->child; c; c = c->next) n++;
    return n;
}

const char *vj_str(VjNode *n)
{
    return (n && n->type == VJ_STR) ? n->str : NULL;
}

double vj_num(VjNode *n)
{
    return n ? n->num : 0.0;
}
