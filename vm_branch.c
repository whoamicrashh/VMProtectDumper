#include "vm_devirt.h"
#include "smtengine.h"

/* Branch inventory for stack-carried (poly) dispatch VMs.
   A VM branch handler is one whose successor varies across executions. The
   successor of such a handler is a pure function of some observable input:
   a vstack byte/qword at entry, eflags, or a model register. The inventory
   replays the write journal once, keeps the current state of the candidate
   slots, and for each multi-successor handler correlates candidate values
   with the observed successor. A correlation is accepted when every distinct
   value maps to one dominant successor with >=97% purity over >=8 instances
   and at least two values have distinct dominant successors. */

#define VMB_MAX_CAND 64
#define VMB_MAX_VAL  32

typedef struct {
    DWORD64 addr;      /* byte slot */
    int     writes;
} VmbByteSlot;

typedef struct {
    DWORD64 value;                 /* observed condition value */
    DWORD64 to[VMB_MAX_SUCC];
    int     to_n[VMB_MAX_SUCC];
    int     succ_n;
    int     total;
    int     wp_occurrence;
    DWORD64 wp_invert_to;
} VmbValMap;

typedef struct {
    DWORD64 handler_rva;
    int     cond_kind;
    DWORD64 cond_addr;
    int     cond_reg;
    VmbValMap vals[VMB_MAX_VAL];
    int     val_n;
    int     instances;
} VmbCand;

static void vmb_val_add(VmbValMap *m, DWORD64 to)
{
    m->total++;
    for (int i = 0; i < m->succ_n; i++) {
        if (m->to[i] == to) { m->to_n[i]++; return; }
    }
    if (m->succ_n < VMB_MAX_SUCC) {
        m->to[m->succ_n] = to;
        m->to_n[m->succ_n] = 1;
        m->succ_n++;
    }
}

static int vmb_val_ok(VmbValMap *m, DWORD64 *dom_out)
{
    /* dominant successor with >=97% purity */
    int best = 0;
    for (int i = 1; i < m->succ_n; i++)
        if (m->to_n[i] > m->to_n[best]) best = i;
    if (!m->succ_n) return 0;
    if (m->to_n[best] * 100 < m->total * 97) return 0;
    if (m->total < 4) return 0;
    *dom_out = m->to[best];
    return 1;
}

int vmb_scan(VmRecorder *r, VmModel *m, VmHandlerStats *h,
             VmBranchInventory *out)
{
    memset(out, 0, sizeof(*out));
    if (!r || !m || !m->found || !h || !h->count) return 0;

    /* 1. successor sets per handler from the instance chain */
    struct SuccSet {
        DWORD64 to[VMB_MAX_SUCC];
        int to_n[VMB_MAX_SUCC];
        int n;
        int instances;
    };
    static struct SuccSet ss[1024];
    static DWORD64 ss_h[1024];
    int ss_n = 0;
    memset(ss, 0, sizeof(ss));

    for (DWORD64 i = 0; i + 1 < h->count; i++) {
        DWORD64 h0 = h->exec[i].handler_rva;
        DWORD64 h1 = h->exec[i + 1].handler_rva;
        int f = -1;
        for (int k = 0; k < ss_n; k++)
            if (ss_h[k] == h0) { f = k; break; }
        if (f < 0 && ss_n < 1024) {
            f = ss_n++;
            ss_h[f] = h0;
        }
        if (f < 0) continue;
        ss[f].instances++;
        int seen = 0;
        for (int s = 0; s < ss[f].n; s++)
            if (ss[f].to[s] == h1) { ss[f].to_n[s]++; seen = 1; break; }
        if (!seen && ss[f].n < VMB_MAX_SUCC) {
            ss[f].to[ss[f].n] = h1;
            ss[f].to_n[ss[f].n] = 1;
            ss[f].n++;
        }
    }
    out->total_handlers = ss_n;
    out->total_instances = h->count;

    int multi = 0;
    for (int k = 0; k < ss_n; k++)
        if (ss[k].n >= 2 && ss[k].instances >= 8) multi++;
    out->multi_successor_handlers = multi;
    if (!multi) return 1;

    /* 2. candidate byte slots: bytes written >=16 times inside the vstack
       window (below the entry rsp of their window) */
    static VmbByteSlot bslots[VMB_MAX_CAND];
    int bn = 0;
    memset(bslots, 0, sizeof(bslots));
    DWORD64 wcur = 0;
    for (DWORD64 i = 0; i + 1 < h->count; i++) {
        VmHandlerExec *x = &h->exec[i];
        DWORD64 s0 = (DWORD64)x->insn_first;
        DWORD64 s1 = s0 + (DWORD64)x->insn_count;
        while (wcur < r->write_count && r->writes[wcur].seq <= s0) wcur++;
        while (wcur < r->write_count && r->writes[wcur].seq < s1) {
            VmTrWrite *w = &r->writes[wcur++];
            if (w->partial || w->size != 1) continue;
            if (m->vm_poly && m->vm_scratch_lo &&
                w->addr >= m->vm_scratch_lo && w->addr < m->vm_scratch_hi)
                continue;
            if (m->vm_poly && w->addr >= m->vm_stack_base) continue;
            if (!m->vm_poly && w->addr >= x->vsp_in) continue;
            int f = -1;
            for (int b = 0; b < bn; b++)
                if (bslots[b].addr == w->addr) { f = b; break; }
            if (f < 0 && bn < VMB_MAX_CAND) {
                bslots[bn].addr = w->addr;
                bslots[bn].writes = 1;
                bn++;
            } else if (f >= 0) {
                bslots[f].writes++;
            }
        }
    }
    int cand_n = 0;
    for (int b = 0; b < bn && cand_n < VMB_MAX_CAND; b++)
        if (bslots[b].writes >= 16) bslots[cand_n++] = bslots[b];

    /* 3. replay the journal once, correlating each candidate condition with
       the successor of multi-successor handlers */
    static VmbCand cands[512];
    int cn = 0;
    memset(cands, 0, sizeof(cands));

    BYTE cur_byte[64];
    int have_byte[64];
    int wcount[64];
    DWORD64 cand_addr[64];
    int nc2 = cand_n < 60 ? cand_n : 60;
    memset(have_byte, 0, sizeof(have_byte));
    memset(wcount, 0, sizeof(wcount));
    for (int b = 0; b < nc2; b++) cand_addr[b] = bslots[b].addr;

    wcur = 0;
    static BYTE memq[64][8];  /* last qword write per tracked vstack slot */
    memset(memq, 0, sizeof(memq));

    for (DWORD64 i = 0; i + 1 < h->count; i++) {
        VmHandlerExec *x = &h->exec[i];
        DWORD64 s0 = (DWORD64)x->insn_first;
        DWORD64 s1 = s0 + (DWORD64)x->insn_count;
        /* advance the journal to the window entry */
        while (wcur < r->write_count && r->writes[wcur].seq <= s0) {
            VmTrWrite *w = &r->writes[wcur++];
            if (w->partial) continue;
            if (w->size == 1) {
                for (int b = 0; b < nc2; b++)
                    if (cand_addr[b] == w->addr) {
                        cur_byte[b] = (BYTE)w->value;
                        have_byte[b] = 1;
                        wcount[b]++;
                    }
            }
        }
        DWORD64 h0 = x->handler_rva, h1 = h->exec[i + 1].handler_rva;
        int f = -1;
        for (int k = 0; k < ss_n; k++)
            if (ss_h[k] == h0) { f = k; break; }
        if (f < 0 || ss[f].n < 2 || ss[f].instances < 8) continue;

        /* try each condition candidate */
        for (int b = 0; b < nc2; b++) {
            if (!have_byte[b]) continue;
            VmbCand *C = NULL;
            for (int c = 0; c < cn; c++)
                if (cands[c].handler_rva == h0 &&
                    cands[c].cond_kind == 0 &&
                    cands[c].cond_addr == cand_addr[b]) { C = &cands[c]; break; }
            if (!C && cn < 512) {
                C = &cands[cn++];
                memset(C, 0, sizeof(*C));
                C->handler_rva = h0;
                C->cond_kind = 0;
                C->cond_addr = cand_addr[b];
            }
            if (!C) continue;
            C->instances++;
            int vi = -1;
            for (int v = 0; v < C->val_n; v++)
                if (C->vals[v].value == (DWORD64)cur_byte[b]) { vi = v; break; }
            if (vi < 0 && C->val_n < VMB_MAX_VAL) {
                vi = C->val_n++;
                memset(&C->vals[vi], 0, sizeof(C->vals[vi]));
                C->vals[vi].value = (DWORD64)cur_byte[b];
            }
            if (vi >= 0) {
                vmb_val_add(&C->vals[vi], h1);
                /* remember the write occurrence that produced this value
                   (the concolic fork patches THAT write; the inversion value
                    is decided later, once all sides of the branch are known) */
                if (!C->vals[vi].wp_occurrence)
                    C->vals[vi].wp_occurrence = wcount[b];
            }
        }
        /* eflags candidate */
        {
            VmbCand *C = NULL;
            for (int c = 0; c < cn; c++)
                if (cands[c].handler_rva == h0 &&
                    cands[c].cond_kind == 2) { C = &cands[c]; break; }
            if (!C && cn < 512) {
                C = &cands[cn++];
                memset(C, 0, sizeof(*C));
                C->handler_rva = h0;
                C->cond_kind = 2;
            }
            if (C) {
                C->instances++;
                DWORD64 efl = (DWORD64)x->entry_eflags & 0xFF;
                int vi = -1;
                for (int v = 0; v < C->val_n; v++)
                    if (C->vals[v].value == efl) { vi = v; break; }
                if (vi < 0 && C->val_n < VMB_MAX_VAL) {
                    vi = C->val_n++;
                    memset(&C->vals[vi], 0, sizeof(C->vals[vi]));
                    C->vals[vi].value = efl;
                }
                if (vi >= 0) vmb_val_add(&C->vals[vi], h1);
            }
        }
        (void)s1; (void)memq;
    }

    /* 4. keep the proven ones: per handler, the best condition candidate */
    for (int k = 0; k < ss_n && out->count < VMB_MAX_BRANCHES; k++) {
        if (ss[k].n < 2 || ss[k].instances < 8) continue;
        int best_c = -1;
        int best_score = 0;
        DWORD64 best_doms[VMB_MAX_VAL];
        int best_valn = 0;
        int best_kind = 0;
        DWORD64 best_addr = 0;
        int best_reg = 0;
        for (int c = 0; c < cn; c++) {
            if (cands[c].handler_rva != ss_h[k]) continue;
            if (cands[c].instances < 8) continue;
            int proven_vals = 0;
            DWORD64 doms[VMB_MAX_VAL];
            for (int v = 0; v < cands[c].val_n; v++) {
                DWORD64 dom;
                if (vmb_val_ok(&cands[c].vals[v], &dom)) {
                    doms[proven_vals++] = dom;
                }
            }
            /* need >=2 distinct dominant successors across values */
            int distinct = 0;
            for (int a = 0; a < proven_vals; a++) {
                int uniq = 1;
                for (int b = 0; b < a; b++)
                    if (doms[b] == doms[a]) { uniq = 0; break; }
                distinct += uniq;
            }
            if (distinct < 2) continue;
            int score = cands[c].instances * distinct;
            if (score > best_score) {
                best_score = score;
                best_c = c;
                for (int a = 0; a < proven_vals; a++) best_doms[a] = doms[a];
                best_valn = proven_vals;
                best_kind = cands[c].cond_kind;
                best_addr = cands[c].cond_addr;
                best_reg = cands[c].cond_reg;
            }
        }
        VmBranchInfo *bi = &out->br[out->count];
        memset(bi, 0, sizeof(*bi));
        bi->handler_rva = ss_h[k];
        bi->instances = ss[k].instances;
        bi->successors = ss[k].n;
        if (best_c >= 0) {
            bi->is_branch = 1;
            bi->cond_kind = best_kind;
            bi->cond_addr = best_addr;
            bi->cond_reg = best_reg;
            int w = 0;
            for (int v = 0; v < cands[best_c].val_n && w < VMB_MAX_SUCC; v++) {
                DWORD64 dom;
                if (!vmb_val_ok(&cands[best_c].vals[v], &dom)) continue;
                int dup = 0;
                for (int q = 0; q < w; q++)
                    if (bi->succ[q].value == cands[best_c].vals[v].value)
                        { dup = 1; break; }
                if (dup) continue;
                bi->succ[w].value = cands[best_c].vals[v].value;
                bi->succ[w].to_rva = dom;
                bi->succ[w].count = cands[best_c].vals[v].total;
                bi->succ[w].wp_occurrence = cands[best_c].vals[v].wp_occurrence;
                bi->succ[w].wp_invert_to = 0;
                w++;
            }
            /* the inversion value for side k is the first RECORDED value of
               a DIFFERENT successor - patching the byte to value^1 (as an
               earlier draft did) produces values the VM never decrypts
               correctly and the fork jumps to garbage; only flipping to a
               recorded other-side value yields the real other path */
            for (int a = 0; a < w; a++) {
                for (int b2 = 0; b2 < w; b2++) {
                    if (b2 == a) continue;
                    if (bi->succ[b2].to_rva != bi->succ[a].to_rva) {
                        bi->succ[a].wp_invert_to = bi->succ[b2].value;
                        break;
                    }
                }
            }
            snprintf(bi->detail, sizeof(bi->detail),
                     "cond=%s 0x%llX over %d instances",
                     best_kind == 2 ? "eflags" : "byte", 
                     (unsigned long long)best_addr,
                     cands[best_c].instances);
            out->proven_branches++;
        } else {
            snprintf(bi->detail, sizeof(bi->detail),
                     "successor varies (%d successors over %d instances), "
                     "no single condition slot proven",
                     ss[k].n, ss[k].instances);
        }
        out->count++;
    }
    return 1;
}

int vmb_write_json(const VmBranchInventory *b, const char *path)
{
    FILE *f = fopen(path, "w");
    if (!f) return 0;
    fprintf(f, "{\n");
    fprintf(f, "  \"total_handlers\": %d,\n", b->total_handlers);
    fprintf(f, "  \"total_instances\": %llu,\n",
            (unsigned long long)b->total_instances);
    fprintf(f, "  \"multi_successor_handlers\": %d,\n",
            b->multi_successor_handlers);
    fprintf(f, "  \"proven_branches\": %d,\n", b->proven_branches);
    fprintf(f, "  \"branches\": [\n");
    for (int i = 0; i < b->count; i++) {
        const VmBranchInfo *bi = &b->br[i];
        fprintf(f,
                "    {\"handler_rva\": \"0x%llX\", \"is_branch\": %s, "
                "\"cond_kind\": %d, \"cond_addr\": \"0x%llX\", "
                "\"cond_reg\": %d, \"instances\": %d, \"successors\": %d, "
                "\"observed\": [",
                (unsigned long long)bi->handler_rva,
                bi->is_branch ? "true" : "false",
                bi->cond_kind, (unsigned long long)bi->cond_addr,
                bi->cond_reg, bi->instances, bi->successors);
        for (int s = 0; s < VMB_MAX_SUCC; s++) {
            if (!bi->succ[s].count) continue;
            fprintf(f, "%s{\"value\": \"0x%llX\", \"to_rva\": \"0x%llX\", "
                       "\"count\": %d, \"wp_occurrence\": %d, "
                       "\"wp_invert_to\": \"0x%llX\"}",
                    s ? ", " : "",
                    (unsigned long long)bi->succ[s].value,
                    (unsigned long long)bi->succ[s].to_rva,
                    bi->succ[s].count,
                    bi->succ[s].wp_occurrence,
                    (unsigned long long)bi->succ[s].wp_invert_to);
        }
        fprintf(f, "], \"detail\": \"");
        vj_escape(f, bi->detail);
        fprintf(f, "\"}%s\n", (i + 1 < b->count) ? "," : "");
    }
    fprintf(f, "  ]\n");
    fprintf(f, "}\n");
    fclose(f);
    return 1;
}
