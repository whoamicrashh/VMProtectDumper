












#include "vm_devirt.h"

static int cfg_find_node(VmCfg *cfg, DWORD64 rva)
{
    for (int i = 0; i < cfg->node_count; i++)
        if (cfg->nodes[i] == rva) return i;
    return -1;
}

static void cfg_add_node(VmCfg *cfg, DWORD64 rva)
{
    if (cfg_find_node(cfg, rva) >= 0) return;
    if (cfg->node_count < 256) cfg->nodes[cfg->node_count++] = rva;
}

static void cfg_add_edge(VmCfg *cfg, DWORD64 from, DWORD64 to,
                         const char *cond, int from_concolic)
{
    cfg_add_node(cfg, from);
    cfg_add_node(cfg, to);
    for (int i = 0; i < cfg->edge_count; i++) {
        if (cfg->edges[i].handler_rva == from && cfg->edges[i].to_rva == to) {
            cfg->edges[i].count++;
            return;
        }
    }
    if (cfg->edge_count >= 4096) return;
    VmCfgEdge *e = &cfg->edges[cfg->edge_count++];
    e->handler_rva = from;
    e->to_rva = to;
    e->count = 1;
    if (cond) snprintf(e->condition, sizeof(e->condition), "%s", cond);
    else e->condition[0] = '\0';
    if (from_concolic) cfg->concolic_edges++;
    else cfg->trace_edges++;
}

int vmcfg_build(VmHandlerStats *h, VmModel *m, VmSemanticsSet *sem,
                VmCfg *cfg)
{
    memset(cfg, 0, sizeof(*cfg));
    if (!h || !h->count) return 0;


    for (DWORD64 i = 0; i + 1 < h->count; i++) {
        DWORD64 a = h->exec[i].handler_rva;
        DWORD64 b = h->exec[i + 1].handler_rva;
        const char *cond = NULL;


        if (sem) {
            for (int k = 0; k < sem->count; k++) {
                if (sem->handler_rva[k] == a &&
                    strncmp(sem->sem[k].pattern, "VM_BRANCH", 9) == 0) {
                    cond = "flags";
                    break;
                }
                if (sem->handler_rva[k] == a &&
                    strcmp(sem->sem[k].pattern, "VM_CMP") == 0) {
                    cond = "cmp-result";
                    break;
                }
            }
        }
        cfg_add_edge(cfg, a, b, cond, 0);
    }
    (void)m;
    return cfg->edge_count > 0;
}


int vmcfg_merge_concolic(VmCfg *cfg, VmRecorder *r)
{
    if (!cfg || !r) return 0;
    static int ev[8192];
    int ev_n = 0;
    static struct { DWORD64 t; int c; } hot[512];
    int hot_n = 0;
    for (DWORD64 i = 0; i < r->ctrl_count; i++) {
        VmTrCtrl *c = &r->ctrl[i];
        if (c->kind != VMTR_CTRL_JMP_IND || !c->has_next) continue;
        int f = -1;
        for (int k = 0; k < hot_n; k++)
            if (hot[k].t == c->next_addr) { f = k; break; }
        if (f < 0 && hot_n < 512) { hot[hot_n].t = c->next_addr; hot[hot_n].c = 1; hot_n++; }
        else if (f >= 0) hot[f].c++;
    }
    for (DWORD64 i = 0; i < r->ctrl_count && ev_n < 8192; i++) {
        VmTrCtrl *c = &r->ctrl[i];
        if (c->kind != VMTR_CTRL_JMP_IND || !c->has_next) continue;
        int f = -1;
        for (int k = 0; k < hot_n; k++)
            if (hot[k].t == c->next_addr) { f = k; break; }
        if (f >= 0 && hot[f].c >= 2) ev[ev_n++] = (int)i;
    }
    for (int i = 0; i + 1 < ev_n; i++) {
        DWORD64 a = r->ctrl[ev[i]].next_addr;
        DWORD64 b = r->ctrl[ev[i + 1]].next_addr;
        int known = 0;
        for (int e = 0; e < cfg->edge_count; e++)
            if (cfg->edges[e].handler_rva == a && cfg->edges[e].to_rva == b) {
                known = 1;
                break;
            }
        if (!known) cfg_add_edge(cfg, a, b, NULL, 1);
    }
    return 1;
}

int vmcfg_write(const VmCfg *cfg, const char *json_path, const char *dot_path)
{
    FILE *f = fopen(json_path, "w");
    if (!f) return 0;
    fprintf(f, "{\n");
    fprintf(f, "  \"nodes\": [");
    for (int i = 0; i < cfg->node_count; i++)
        fprintf(f, "%s\"0x%llX\"", i ? ", " : "",
                (unsigned long long)cfg->nodes[i]);
    fprintf(f, "],\n");
    fprintf(f, "  \"node_count\": %d,\n", cfg->node_count);
    fprintf(f, "  \"edge_count\": %d,\n", cfg->edge_count);
    fprintf(f, "  \"trace_edges\": %d,\n", cfg->trace_edges);
    fprintf(f, "  \"concolic_edges\": %d,\n", cfg->concolic_edges);
    fprintf(f, "  \"edges\": [\n");
    for (int i = 0; i < cfg->edge_count; i++) {
        const VmCfgEdge *e = &cfg->edges[i];
        fprintf(f,
                "    {\"from\": \"0x%llX\", \"to\": \"0x%llX\", "
                "\"count\": %d, \"condition\": \"%s\"}%s\n",
                (unsigned long long)e->handler_rva,
                (unsigned long long)e->to_rva,
                e->count, e->condition, (i + 1 < cfg->edge_count) ? "," : "");
    }
    fprintf(f, "  ]\n");
    fprintf(f, "}\n");
    fclose(f);

    if (dot_path) {
        FILE *d = fopen(dot_path, "w");
        if (!d) return 1;
        fprintf(d, "digraph vm_handlers {\n");
        fprintf(d, "  node [shape=box, fontname=\"monospace\"];\n");
        for (int i = 0; i < cfg->node_count; i++)
            fprintf(d, "  n%p [label=\"0x%llX\"];\n",
                    (void *)(uintptr_t)cfg->nodes[i],
                    (unsigned long long)cfg->nodes[i]);
        for (int i = 0; i < cfg->edge_count; i++) {
            const VmCfgEdge *e = &cfg->edges[i];
            fprintf(d, "  n%p -> n%p [label=\"%s x%d\"];\n",
                    (void *)(uintptr_t)e->handler_rva,
                    (void *)(uintptr_t)e->to_rva,
                    e->condition[0] ? e->condition : "",
                    e->count);
        }
        fprintf(d, "}\n");
        fclose(d);
    }
    return 1;
}
