#include "vmpdevirt.h"
#include "smtengine.h"

#define LIFT_MAX_TRACE 65536
#define LIFT_TOP_PAGES 8
#define LIFT_PSEUDO_LINES 600

typedef struct {
    tu64 addr;
    tu8  len;
    tu8  bytes[15];
    const char *mnemonic;
    SmtInsn ins;
} LiftInsn;

typedef struct {
    tu64 page;
    int  count;
} LiftPage;

static const char *g_cats[8] = {
    "data-transfer", "arith", "logic-bitops", "control-flow",
    "stack", "compare", "sign-extend", "other"
};

static int lift_category(SmtInsn *ins)
{
    switch (ins->op) {
    case SMT_OP_MOV:
    case SMT_OP_MOVZX:
    case SMT_OP_MOVSX:
    case SMT_OP_MOVSXD:
    case SMT_OP_LEA:
    case SMT_OP_XCHG:
        return 0;
    case SMT_OP_ADD:
    case SMT_OP_ADC:
    case SMT_OP_SBB:
    case SMT_OP_SUB:
    case SMT_OP_INC:
    case SMT_OP_DEC:
    case SMT_OP_NOT:
    case SMT_OP_NEG:
    case SMT_OP_MUL:
    case SMT_OP_IMUL2:
    case SMT_OP_IMUL3:
    case SMT_OP_DIV:
    case SMT_OP_IDIV:
    case SMT_OP_CWDE:
        return 1;
    case SMT_OP_AND:
    case SMT_OP_OR:
    case SMT_OP_XOR:
    case SMT_OP_SHL:
    case SMT_OP_SHR:
    case SMT_OP_SAR:
    case SMT_OP_ROL:
    case SMT_OP_ROR:
    case SMT_OP_BT:
    case SMT_OP_BTS:
    case SMT_OP_BTR:
    case SMT_OP_BTC:
    case SMT_OP_BSF:
    case SMT_OP_BSR:
    case SMT_OP_BSWAP:
        return 2;
    case SMT_OP_JMP:
    case SMT_OP_JCC:
    case SMT_OP_CALL:
    case SMT_OP_RET:
    case SMT_OP_LOOP:
    case SMT_OP_JRCXZ:
        return 3;
    case SMT_OP_PUSH:
    case SMT_OP_POP:
    case SMT_OP_PUSHF:
    case SMT_OP_POPF:
        return 4;
    case SMT_OP_CMP:
    case SMT_OP_TEST:
        return 5;
    case SMT_OP_CDQ:
        return 6;
    default:
        return 7;
    }
}

static int lift_is_indirect_jump(SmtInsn *ins)
{
    if (ins->op != SMT_OP_JMP && ins->op != SMT_OP_CALL) return 0;
    return ins->dst.type == SMT_REG || ins->dst.type == SMT_MEM;
}

static void lift_operand(char *buf, size_t cap, SmtOperand *op)
{
    if (op->type == SMT_REG) {
        snprintf(buf, cap, "%s", smt_reg_names[op->reg]);
        return;
    }
    if (op->type == SMT_IMM) {
        snprintf(buf, cap, "0x%llX", (unsigned long long)op->imm);
        return;
    }
    if (op->type == SMT_MEM) {
        char base[48];
        if (op->riprel) snprintf(base, sizeof(base), "riprel");
        else if (op->base == 0xFF) snprintf(base, sizeof(base), "abs");
        else snprintf(base, sizeof(base), "%s", smt_reg_names[op->base]);
        if (op->index != 0 && op->index != 0xFF)
            snprintf(buf, cap, "[%s+%s*%u+0x%X]", base,
                     smt_reg_names[op->index], op->scale, op->disp);
        else if (op->disp)
            snprintf(buf, cap, "[%s+0x%X]", base, op->disp);
        else
            snprintf(buf, cap, "[%s]", base);
        return;
    }
    snprintf(buf, cap, "void");
}

static void lift_fill_pages(SmtState *S, LiftInsn *trace, int n)
{
    for (int i = 0; i < n; i++) {
        for (int b = 0; b < trace[i].len; b++) {
            tu64 a = trace[i].addr + (tu64)b;
            tu8 *pg = smt_page_get(&S->mem, a);
            if (pg) pg[a % SMT_PAGE_SIZE] = trace[i].bytes[b];
        }
    }
}

int vmp_lift_run(const char *report_path, const char *out_dir)
{
    VjNode *rep = vj_parse_file(report_path);
    if (!rep) {
        printf("[-] lift: cannot read %s\n", report_path);
        return 0;
    }

    VjNode *last = vj_get(rep, "last_insns");
    if (!last || last->type != VJ_ARR) {
        printf("[-] lift: no last_insns in report\n");
        vj_free(rep);
        return 0;
    }

    LiftInsn *trace = (LiftInsn *)calloc(LIFT_MAX_TRACE, sizeof(LiftInsn));
    if (!trace) { vj_free(rep); return 0; }

    int logged = vj_len(last);
    int n = 0;
    for (int i = 0; i < logged && n < LIFT_MAX_TRACE; i++) {
        VjNode *entry = vj_index(last, i);
        if (!entry || entry->type != VJ_ARR) continue;
        VjNode *addr_n = vj_index(entry, 0);
        VjNode *hex_n = vj_index(entry, 1);
        const char *hex = vj_str(hex_n);
        if (!addr_n || !hex) continue;
        LiftInsn *t = &trace[n++];
        t->addr = (tu64)vj_num(addr_n);
        for (const char *p = hex; *p && p[1] && t->len < 15; p += 2) {
            unsigned v;
            if (sscanf(p, "%2x", &v) != 1) break;
            t->bytes[t->len++] = (tu8)v;
        }
    }

    SmtState *S = (SmtState *)calloc(1, sizeof(SmtState));
    if (!S) {
        free(trace);
        vj_free(rep);
        return 0;
    }
    S->cpu.mode64 = 1;
    lift_fill_pages(S, trace, n);

    int cats[8];
    memset(cats, 0, sizeof(cats));
    for (int i = 0; i < n; i++) {
        smt_decode(S, trace[i].addr, &trace[i].ins);
        trace[i].mnemonic = smt_mnemonic(&trace[i].ins);
        cats[lift_category(&trace[i].ins)]++;
    }

    printf("[*] lift: %d instructions of %d logged\n", n, logged);
    printf("[*] lift classification:\n");
    int order[8];
    for (int i = 0; i < 8; i++) order[i] = i;
    for (int i = 0; i < 8; i++)
        for (int j = i + 1; j < 8; j++)
            if (cats[order[j]] > cats[order[i]]) {
                int t = order[i];
                order[i] = order[j];
                order[j] = t;
            }
    for (int i = 0; i < 8; i++) {
        if (!cats[order[i]]) continue;
        printf("    %-14s %6d\n", g_cats[order[i]], cats[order[i]]);
    }

    LiftPage *all_pages = (LiftPage *)calloc(LIFT_MAX_TRACE, sizeof(LiftPage));
    int page_count = 0;
    if (all_pages) {
        for (int i = 0; i < n; i++) {
            tu64 page = trace[i].addr & ~0xFFFULL;
            int found = -1;
            for (int k = 0; k < page_count; k++)
                if (all_pages[k].page == page) { found = k; break; }
            if (found < 0) {
                all_pages[page_count].page = page;
                all_pages[page_count].count = 1;
                page_count++;
            } else {
                all_pages[found].count++;
            }
        }
        for (int i = 0; i < page_count; i++)
            for (int j = i + 1; j < page_count; j++)
                if (all_pages[j].count > all_pages[i].count) {
                    LiftPage t = all_pages[i];
                    all_pages[i] = all_pages[j];
                    all_pages[j] = t;
                }
    }

    printf("[*] lift hot pages:\n");
    for (int k = 0; k < LIFT_TOP_PAGES && k < page_count; k++)
        printf("    page 0x%llX: %d instructions\n",
               (unsigned long long)all_pages[k].page, all_pages[k].count);

    int handlers = 0;
    int in_handler = 0;
    for (int i = 0; i < n; i++) {
        if (!in_handler) handlers++;
        in_handler = 1;
        if (lift_is_indirect_jump(&trace[i].ins)) in_handler = 0;
    }
    printf("[*] lift: %d handler blocks between computed jumps\n", handlers);

    char path[MAX_PATH];
    snprintf(path, sizeof(path), VMP_PATH_FMT "devirtualized_trace.txt", out_dir);
    FILE *f = fopen(path, "w");
    if (f) {
        int lines = n < LIFT_PSEUDO_LINES ? n : LIFT_PSEUDO_LINES;
        for (int i = 0; i < lines; i++) {
            char d[64], s[64], t[64];
            d[0] = s[0] = t[0] = '\0';
            if (trace[i].ins.dst.type) lift_operand(d, sizeof(d), &trace[i].ins.dst);
            if (trace[i].ins.src.type) lift_operand(s, sizeof(s), &trace[i].ins.src);
            if (trace[i].ins.third.type) lift_operand(t, sizeof(t), &trace[i].ins.third);
            fprintf(f, "0x%llX: %s", (unsigned long long)trace[i].addr, trace[i].mnemonic);
            if (d[0]) fprintf(f, " %s", d);
            if (s[0]) fprintf(f, ", %s", s);
            if (t[0]) fprintf(f, ", %s", t);
            fprintf(f, "\n");
        }
        fclose(f);
        printf("[+] lift: %s, %d lines\n", path, n < LIFT_PSEUDO_LINES ? n : LIFT_PSEUDO_LINES);
    }

    snprintf(path, sizeof(path), VMP_PATH_FMT "lift_summary.json", out_dir);
    f = fopen(path, "w");
    if (f) {
        fprintf(f, "{\n");
        fprintf(f, "  \"total_trace\": %d,\n", n);
        fprintf(f, "  \"logged_trace\": %d,\n", logged);
        fprintf(f, "  \"categories\": {\n");
        for (int i = 0; i < 8; i++)
            fprintf(f, "    \"%s\": %d%s\n", g_cats[i], cats[i],
                    (i < 7) ? "," : "");
        fprintf(f, "  },\n");
        fprintf(f, "  \"hot_pages\": {\n");
        for (int k = 0; k < LIFT_TOP_PAGES && k < page_count; k++)
            fprintf(f, "    \"0x%llX\": %d%s\n",
                    (unsigned long long)all_pages[k].page, all_pages[k].count,
                    (k + 1 < LIFT_TOP_PAGES && k + 1 < page_count) ? "," : "");
        fprintf(f, "  },\n");
        fprintf(f, "  \"handlers_detected\": %d,\n", handlers);

        VjNode *stop = vj_get(rep, "stop_reason");
        const char *stop_s = vj_str(stop);
        fprintf(f, "  \"stop_reason\": ");
        if (stop_s) {
            fprintf(f, "\"");
            vj_escape(f, stop_s);
            fprintf(f, "\",\n");
        } else {
            fprintf(f, "null,\n");
        }

        fprintf(f, "  \"api_calls\": [\n");
        int api_count = 0;
        VjNode *apis = vj_get(rep, "api_calls");
        if (apis && apis->type == VJ_ARR) {
            api_count = vj_len(apis);
            for (int i = 0; i < api_count; i++) {
                VjNode *call = vj_index(apis, i);
                VjNode *name = call ? vj_get(call, "api") : NULL;
                const char *ns = vj_str(name);
                fprintf(f, "    {\"api\": \"%s\"}%s\n", ns ? ns : "",
                        (i < api_count - 1) ? "," : "");
            }
        }
        fprintf(f, "  ]\n");
        fprintf(f, "}\n");
        fclose(f);
        printf("[+] lift: %s, %d api calls\n", path, api_count);
    }

    free(all_pages);
    free(S);
    free(trace);
    vj_free(rep);
    return 1;
}
