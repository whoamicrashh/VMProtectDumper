















#include "vm_devirt.h"
#include "smtengine.h"

#ifdef HAVE_CAPSTONE
#include <capstone/capstone.h>
#include <capstone/x86.h>
#endif

static const char *g_reg_names[17] = {
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "rip"
};

const char *vdec_reg_name(int idx)
{
    if (idx == VIP_POLY) return "poly";
    if (idx == -1) return "-";
    if (idx < 0 || idx > 16) return "?";
    return g_reg_names[idx];
}



static SmtState *g_scratch = NULL;

static SmtState *builtin_scratch(void)
{
    if (g_scratch) return g_scratch;
    g_scratch = (SmtState *)calloc(1, sizeof(SmtState));
    if (!g_scratch) return NULL;
    g_scratch->cpu.mode64 = 1;
    return g_scratch;
}

int vdec_decode_at(const BYTE *code, int max_len, VdecInsn *out)
{
    SmtState *S = builtin_scratch();
    if (!S) return 0;
    const tu64 SC = 0x100000ULL;
    if (max_len > (int)SMT_PAGE_SIZE) max_len = (int)SMT_PAGE_SIZE;
    tu8 *pg = smt_page_get(&S->mem, SC);
    memset(pg, 0, SMT_PAGE_SIZE);
    memcpy(pg, code, (size_t)max_len);
    SmtInsn ins;
    memset(&ins, 0, sizeof(ins));
    if (!smt_decode(S, SC, &ins)) return 0;

    memset(out, 0, sizeof(*out));
    out->len = ins.len > 15 ? 15 : ins.len;
    memcpy(out->bytes, code, (size_t)out->len);
    out->mnemonic = smt_mnemonic(&ins);
    out->has_riprel = (ins.dst.riprel || ins.src.riprel || ins.third.riprel);
    out->cc = (ins.cond > 15) ? -1 : (int)ins.cond;

    static const struct { int smt; int own; } map[] = {
        {SMT_OP_MOV, VDEC_INS_MOV}, {SMT_OP_MOVZX, VDEC_INS_MOVZX},
        {SMT_OP_MOVSX, VDEC_INS_MOVSX}, {SMT_OP_MOVSXD, VDEC_INS_MOVSXD},
        {SMT_OP_LEA, VDEC_INS_LEA}, {SMT_OP_XCHG, VDEC_INS_XCHG},
        {SMT_OP_ADD, VDEC_INS_ADD}, {SMT_OP_ADC, VDEC_INS_ADC},
        {SMT_OP_SUB, VDEC_INS_SUB}, {SMT_OP_SBB, VDEC_INS_SBB},
        {SMT_OP_AND, VDEC_INS_AND}, {SMT_OP_OR, VDEC_INS_OR},
        {SMT_OP_XOR, VDEC_INS_XOR}, {SMT_OP_SHL, VDEC_INS_SHL},
        {SMT_OP_SHR, VDEC_INS_SHR}, {SMT_OP_SAR, VDEC_INS_SAR},
        {SMT_OP_ROL, VDEC_INS_ROL}, {SMT_OP_ROR, VDEC_INS_ROR},
        {SMT_OP_INC, VDEC_INS_INC}, {SMT_OP_DEC, VDEC_INS_DEC},
        {SMT_OP_NOT, VDEC_INS_NOT}, {SMT_OP_NEG, VDEC_INS_NEG},
        {SMT_OP_CMP, VDEC_INS_CMP}, {SMT_OP_TEST, VDEC_INS_TEST},
        {SMT_OP_PUSH, VDEC_INS_PUSH}, {SMT_OP_POP, VDEC_INS_POP},
        {SMT_OP_CALL, VDEC_INS_CALL_}, {SMT_OP_RET, VDEC_INS_RET_},
        {SMT_OP_JMP, VDEC_INS_JMP_}, {SMT_OP_JCC, VDEC_INS_JCC_},
        {SMT_OP_LEAVE, VDEC_INS_LEAVE}, {SMT_OP_CDQ, VDEC_INS_CDQ},
        {SMT_OP_CWDE, VDEC_INS_CWDE}, {SMT_OP_NOP, VDEC_INS_NOP_},
        {SMT_OP_BT, VDEC_INS_BT}, {SMT_OP_MUL, VDEC_INS_MUL},
        {SMT_OP_IMUL2, VDEC_INS_IMUL}, {SMT_OP_IMUL3, VDEC_INS_IMUL},
        {SMT_OP_RDTSC, VDEC_INS_RDTSC}, {SMT_OP_PUSHF, VDEC_INS_PUSHF},
        {SMT_OP_POPF, VDEC_INS_POPF}, {0, 0}
    };
    out->insn = VDEC_INS_OTHER;
    for (int i = 0; map[i].smt; i++)
        if (map[i].smt == ins.op) { out->insn = map[i].own; break; }

    SmtOperand *srcs[3] = {&ins.dst, &ins.src, &ins.third};
    for (int i = 0; i < 3 && out->op_count < 4; i++) {
        SmtOperand *so = srcs[i];
        if (so->type == SMT_NONE) break;
        VdecOperand *d = &out->ops[out->op_count++];
        memset(d, 0, sizeof(*d));
        d->size = so->size ? so->size : 4;
        if (so->type == SMT_REG) {
            d->type = VDEC_T_REG;
            d->reg = (so->reg > 15) ? 0xFF : so->reg;
            d->access = (i == 0) ? 2 : 1;
        } else if (so->type == SMT_IMM) {
            d->type = VDEC_T_IMM;
            d->imm = so->imm;
            d->access = 1;
        } else if (so->type == SMT_MEM) {
            d->type = VDEC_T_MEM;
            d->base = so->base == 0xFF ? 0xFF : so->base;
            d->index = (so->index && so->index != 0xFF) ? so->index : 0xFF;
            d->scale = so->scale ? so->scale : 1;
            d->disp = so->disp;
            d->riprel = so->riprel;
            d->access = (i == 0) ? 2 : 1;
        }
    }

    switch (ins.op) {
    case SMT_OP_JMP:
        out->op_class = VDEC_OP_JMP;
        out->is_indirect = (ins.dst.type == SMT_REG || ins.dst.type == SMT_MEM);
        break;
    case SMT_OP_JCC:
        out->op_class = VDEC_OP_JCC;
        out->is_conditional = 1;
        break;
    case SMT_OP_CALL:
        out->op_class = VDEC_OP_CALL;
        out->is_indirect = (ins.dst.type == SMT_REG || ins.dst.type == SMT_MEM);
        break;
    case SMT_OP_RET:
    case SMT_OP_LEAVE:
        out->op_class = VDEC_OP_RET;
        break;
    case SMT_OP_NOP:
    case SMT_OP_ENDBR:
    case SMT_OP_PAUSE:
        out->op_class = VDEC_OP_NOP;
        break;
    case SMT_OP_LOOP:
    case SMT_OP_JRCXZ:
        out->op_class = VDEC_OP_JCC;
        out->is_conditional = 1;
        break;
    default:
        out->op_class = VDEC_OP_OTHER;
        break;
    }
    return 1;
}



#ifdef HAVE_CAPSTONE

static csh g_cs = 0;
static int g_cs_mode = 0;
int g_vdec_force_builtin = 0;

static int cs_reg_to_canon_ex(int r, int *hi8)
{
    if (hi8) *hi8 = 0;
    switch (r) {
    case X86_REG_RAX: case X86_REG_EAX: case X86_REG_AX: case X86_REG_AL:
        return 0;
    case X86_REG_AH: if (hi8) *hi8 = 1; return 0;
    case X86_REG_RCX: case X86_REG_ECX: case X86_REG_CX: case X86_REG_CL:
        return 1;
    case X86_REG_CH: if (hi8) *hi8 = 1; return 1;
    case X86_REG_RDX: case X86_REG_EDX: case X86_REG_DX: case X86_REG_DL:
        return 2;
    case X86_REG_DH: if (hi8) *hi8 = 1; return 2;
    case X86_REG_RBX: case X86_REG_EBX: case X86_REG_BX: case X86_REG_BL:
        return 3;
    case X86_REG_BH: if (hi8) *hi8 = 1; return 3;
    case X86_REG_RSP: case X86_REG_ESP: case X86_REG_SP: case X86_REG_SPL:
        return 4;
    case X86_REG_RBP: case X86_REG_EBP: case X86_REG_BP: case X86_REG_BPL:
        return 5;
    case X86_REG_RSI: case X86_REG_ESI: case X86_REG_SI: case X86_REG_SIL:
        return 6;
    case X86_REG_RDI: case X86_REG_EDI: case X86_REG_DI: case X86_REG_DIL:
        return 7;
    case X86_REG_R8:  case X86_REG_R8D:  case X86_REG_R8W:  case X86_REG_R8B:  return 8;
    case X86_REG_R9:  case X86_REG_R9D:  case X86_REG_R9W:  case X86_REG_R9B:  return 9;
    case X86_REG_R10: case X86_REG_R10D: case X86_REG_R10W: case X86_REG_R10B: return 10;
    case X86_REG_R11: case X86_REG_R11D: case X86_REG_R11W: case X86_REG_R11B: return 11;
    case X86_REG_R12: case X86_REG_R12D: case X86_REG_R12W: case X86_REG_R12B: return 12;
    case X86_REG_R13: case X86_REG_R13D: case X86_REG_R13W: case X86_REG_R13B: return 13;
    case X86_REG_R14: case X86_REG_R14D: case X86_REG_R14W: case X86_REG_R14B: return 14;
    case X86_REG_R15: case X86_REG_R15D: case X86_REG_R15W: case X86_REG_R15B: return 15;
    default: return -1;
    }
}

static int cs_reg_to_canon(int r)
{
    return cs_reg_to_canon_ex(r, NULL);
}

static const struct { int cs; int own; } g_cc_map[] = {
    {X86_INS_JO, 0}, {X86_INS_JNO, 1}, {X86_INS_JB, 2}, {X86_INS_JAE, 3},
    {X86_INS_JE, 4}, {X86_INS_JNE, 5}, {X86_INS_JBE, 6}, {X86_INS_JA, 7},
    {X86_INS_JS, 8}, {X86_INS_JNS, 9}, {X86_INS_JP, 10}, {X86_INS_JNP, 11},
    {X86_INS_JL, 12}, {X86_INS_JGE, 13}, {X86_INS_JLE, 14}, {X86_INS_JG, 15},
    {X86_INS_SETO, 0}, {X86_INS_SETNO, 1}, {X86_INS_SETB, 2}, {X86_INS_SETAE, 3},
    {X86_INS_SETE, 4}, {X86_INS_SETNE, 5}, {X86_INS_SETBE, 6}, {X86_INS_SETA, 7},
    {X86_INS_SETS, 8}, {X86_INS_SETNS, 9}, {X86_INS_SETP, 10}, {X86_INS_SETNP, 11},
    {X86_INS_SETL, 12}, {X86_INS_SETGE, 13}, {X86_INS_SETLE, 14}, {X86_INS_SETG, 15},
    {X86_INS_CMOVO, 0}, {X86_INS_CMOVNO, 1}, {X86_INS_CMOVB, 2}, {X86_INS_CMOVBE, 6},
    {X86_INS_CMOVAE, 3}, {X86_INS_CMOVA, 7}, {X86_INS_CMOVE, 4}, {X86_INS_CMOVNE, 5},
    {X86_INS_CMOVS, 8}, {X86_INS_CMOVNS, 9}, {X86_INS_CMOVP, 10}, {X86_INS_CMOVNP, 11},
    {X86_INS_CMOVL, 12}, {X86_INS_CMOVGE, 13}, {X86_INS_CMOVLE, 14}, {X86_INS_CMOVG, 15},
    {0, -1}
};

static int cs_cc_of(int id)
{
    for (int i = 0; g_cc_map[i].cs; i++)
        if (g_cc_map[i].cs == id) return g_cc_map[i].own;
    return -1;
}

static const struct { int cs; int own; } g_ins_map[] = {
    {X86_INS_MOV,    VDEC_INS_MOV},
    {X86_INS_MOVABS, VDEC_INS_MOV},
    {X86_INS_MOVZX,  VDEC_INS_MOVZX},
    {X86_INS_MOVSX,  VDEC_INS_MOVSX},
    {X86_INS_MOVSXD, VDEC_INS_MOVSXD},
    {X86_INS_LEA,    VDEC_INS_LEA},
    {X86_INS_XCHG,   VDEC_INS_XCHG},
    {X86_INS_ADD,    VDEC_INS_ADD},
    {X86_INS_ADC,    VDEC_INS_ADC},
    {X86_INS_SUB,    VDEC_INS_SUB},
    {X86_INS_SBB,    VDEC_INS_SBB},
    {X86_INS_AND,    VDEC_INS_AND},
    {X86_INS_OR,     VDEC_INS_OR},
    {X86_INS_XOR,    VDEC_INS_XOR},
    {X86_INS_SHL,    VDEC_INS_SHL},
    {X86_INS_SHR,    VDEC_INS_SHR},
    {X86_INS_SAR,    VDEC_INS_SAR},
    {X86_INS_ROL,    VDEC_INS_ROL},
    {X86_INS_ROR,    VDEC_INS_ROR},
    {X86_INS_INC,    VDEC_INS_INC},
    {X86_INS_DEC,    VDEC_INS_DEC},
    {X86_INS_NOT,    VDEC_INS_NOT},
    {X86_INS_NEG,    VDEC_INS_NEG},
    {X86_INS_CMP,    VDEC_INS_CMP},
    {X86_INS_TEST,   VDEC_INS_TEST},
    {X86_INS_PUSH,   VDEC_INS_PUSH},
    {X86_INS_POP,    VDEC_INS_POP},
    {X86_INS_CALL,   VDEC_INS_CALL_},
    {X86_INS_RET,   VDEC_INS_RET_},
    {X86_INS_JMP,    VDEC_INS_JMP_},
    {X86_INS_JO,     VDEC_INS_JCC_},
    {X86_INS_JNO,    VDEC_INS_JCC_},
    {X86_INS_JB,     VDEC_INS_JCC_},
    {X86_INS_JAE,    VDEC_INS_JCC_},
    {X86_INS_JE,     VDEC_INS_JCC_},
    {X86_INS_JNE,    VDEC_INS_JCC_},
    {X86_INS_JBE,    VDEC_INS_JCC_},
    {X86_INS_JA,     VDEC_INS_JCC_},
    {X86_INS_JS,     VDEC_INS_JCC_},
    {X86_INS_JNS,    VDEC_INS_JCC_},
    {X86_INS_JP,     VDEC_INS_JCC_},
    {X86_INS_JNP,    VDEC_INS_JCC_},
    {X86_INS_JL,     VDEC_INS_JCC_},
    {X86_INS_JGE,    VDEC_INS_JCC_},
    {X86_INS_JLE,    VDEC_INS_JCC_},
    {X86_INS_JG,     VDEC_INS_JCC_},
    {X86_INS_LOOP,   VDEC_INS_JCC_},
    {X86_INS_LOOPE,  VDEC_INS_JCC_},
    {X86_INS_LOOPNE, VDEC_INS_JCC_},
    {X86_INS_JRCXZ,  VDEC_INS_JCC_},
    {X86_INS_SETO,   VDEC_INS_SETCC},
    {X86_INS_SETNO,  VDEC_INS_SETCC},
    {X86_INS_SETB,   VDEC_INS_SETCC},
    {X86_INS_SETAE,  VDEC_INS_SETCC},
    {X86_INS_SETE,   VDEC_INS_SETCC},
    {X86_INS_SETNE,  VDEC_INS_SETCC},
    {X86_INS_SETBE,  VDEC_INS_SETCC},
    {X86_INS_SETA,   VDEC_INS_SETCC},
    {X86_INS_SETS,   VDEC_INS_SETCC},
    {X86_INS_SETNS,  VDEC_INS_SETCC},
    {X86_INS_SETP,   VDEC_INS_SETCC},
    {X86_INS_SETNP,  VDEC_INS_SETCC},
    {X86_INS_SETL,   VDEC_INS_SETCC},
    {X86_INS_SETGE,  VDEC_INS_SETCC},
    {X86_INS_SETLE,  VDEC_INS_SETCC},
    {X86_INS_SETG,   VDEC_INS_SETCC},
    {X86_INS_CMOVO,  VDEC_INS_CMOVCC},
    {X86_INS_CMOVNO, VDEC_INS_CMOVCC},
    {X86_INS_CMOVB,  VDEC_INS_CMOVCC},
    {X86_INS_CMOVAE, VDEC_INS_CMOVCC},
    {X86_INS_CMOVE,  VDEC_INS_CMOVCC},
    {X86_INS_CMOVNE, VDEC_INS_CMOVCC},
    {X86_INS_CMOVBE, VDEC_INS_CMOVCC},
    {X86_INS_CMOVA,  VDEC_INS_CMOVCC},
    {X86_INS_CMOVS,  VDEC_INS_CMOVCC},
    {X86_INS_CMOVNS, VDEC_INS_CMOVCC},
    {X86_INS_CMOVP,  VDEC_INS_CMOVCC},
    {X86_INS_CMOVNP, VDEC_INS_CMOVCC},
    {X86_INS_CMOVL,  VDEC_INS_CMOVCC},
    {X86_INS_CMOVGE, VDEC_INS_CMOVCC},
    {X86_INS_CMOVLE, VDEC_INS_CMOVCC},
    {X86_INS_CMOVG,  VDEC_INS_CMOVCC},
    {X86_INS_LEAVE,  VDEC_INS_LEAVE},
    {X86_INS_CDQ,    VDEC_INS_CDQ},
    {X86_INS_CDQE,   VDEC_INS_CDQE},
    {X86_INS_CWDE,   VDEC_INS_CWDE},
    {X86_INS_NOP,    VDEC_INS_NOP_},
    {X86_INS_BT,     VDEC_INS_BT},
    {X86_INS_MUL,    VDEC_INS_MUL},
    {X86_INS_IMUL,   VDEC_INS_IMUL},
    {X86_INS_RDTSC,  VDEC_INS_RDTSC},
    {X86_INS_PUSHF,  VDEC_INS_PUSHF},
    {X86_INS_PUSHFQ, VDEC_INS_PUSHF},
    {X86_INS_POPF,   VDEC_INS_POPF},
    {X86_INS_POPFQ,  VDEC_INS_POPF},
    {0, 0}
};

static int cs_insn_id_to_own(int id)
{
    for (int i = 0; g_ins_map[i].cs; i++)
        if (g_ins_map[i].cs == id) return g_ins_map[i].own;
    return VDEC_INS_OTHER;
}

static int cs_ensure(void)
{
    if (g_cs_mode == 1) return 1;
    if (g_cs_mode == -1) return 0;
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &g_cs) != CS_ERR_OK) {
        g_cs_mode = -1;
        return 0;
    }
    cs_option(g_cs, CS_OPT_DETAIL, CS_OPT_ON);
    g_cs_mode = 1;
    return 1;
}

int vdec_decode_ex(const BYTE *code, int max_len, VdecInsn *out, int force_builtin)
{
    if (force_builtin) return vdec_decode_at(code, max_len, out);
    if (!cs_ensure())  return vdec_decode_at(code, max_len, out);

    cs_insn *ci = NULL;
    size_t n = cs_disasm(g_cs, code, (size_t)max_len, 0, 1, &ci);
    if (n != 1 || !ci) return 0;

    memset(out, 0, sizeof(*out));
    out->len = (int)ci->size;
    if (out->len > 15) out->len = 15;
    memcpy(out->bytes, ci->bytes, (size_t)out->len);

    static char keep[32];
    snprintf(keep, sizeof(keep), "%s", ci->mnemonic);
    out->mnemonic = keep;
    out->cc = cs_cc_of(ci->id);
    out->insn = cs_insn_id_to_own(ci->id);
    if (out->insn == VDEC_INS_OTHER && out->cc >= 0)
        out->insn = (ci->id >= X86_INS_SETO && ci->id <= X86_INS_SETG)
                        ? VDEC_INS_SETCC
                        : VDEC_INS_CMOVCC;

    cs_x86 *x = &ci->detail->x86;
    out->op_count = 0;
    for (size_t i = 0; i < x->op_count && i < 4; i++) {
        cs_x86_op *op = &x->operands[i];
        VdecOperand *d = &out->ops[out->op_count++];
        memset(d, 0, sizeof(*d));
        d->access = (op->access == CS_AC_WRITE) ? 2 : 1;
        if (op->access == (CS_AC_READ | CS_AC_WRITE)) d->access = 3;
        switch (op->type) {
        case X86_OP_REG: {
            int hi8 = 0;
            d->type = VDEC_T_REG;
            d->reg = (BYTE)cs_reg_to_canon_ex(op->reg, &hi8);
            d->size = (BYTE)op->size;
            d->riprel = (BYTE)hi8;
            break;
        }
        case X86_OP_IMM:
            d->type = VDEC_T_IMM;
            d->imm = (DWORD64)op->imm;
            d->size = (BYTE)op->size;
            break;
        case X86_OP_MEM:
            d->type = VDEC_T_MEM;
            d->size = (BYTE)op->size;
            d->base = (BYTE)cs_reg_to_canon(op->mem.base);
            d->index = (BYTE)cs_reg_to_canon(op->mem.index);
            d->scale = (BYTE)op->mem.scale;
            d->disp = (DWORD)(op->mem.disp & 0xFFFFFFFFu);
            if (op->mem.base == X86_REG_RIP) d->riprel = 1;
            break;
        default:
            d->type = VDEC_T_NONE;
            break;
        }
    }

    int gid_jump = cs_insn_group(g_cs, ci, X86_GRP_JUMP) != 0;
    int gid_call = cs_insn_group(g_cs, ci, X86_GRP_CALL) != 0;
    int gid_ret  = cs_insn_group(g_cs, ci, X86_GRP_RET) != 0;
    int has_imm = 0;
    for (int i = 0; i < out->op_count; i++) {
        if (out->ops[i].type == VDEC_T_IMM) has_imm = 1;
        if (out->ops[i].riprel) out->has_riprel = 1;
    }

    if (gid_ret) {
        out->op_class = VDEC_OP_RET;
    } else if (gid_call) {
        out->op_class = VDEC_OP_CALL;
        out->is_indirect = !has_imm;
    } else if (gid_jump) {
        int cc = cs_cc_of(ci->id);
        out->is_conditional = (cc >= 0) || ci->id == X86_INS_LOOP ||
                              ci->id == X86_INS_LOOPE ||
                              ci->id == X86_INS_LOOPNE ||
                              ci->id == X86_INS_JRCXZ;
        out->op_class = out->is_conditional ? VDEC_OP_JCC : VDEC_OP_JMP;
        out->is_indirect = !has_imm;
    } else if (ci->id == X86_INS_NOP || ci->id == X86_INS_FNOP ||
               ci->id == X86_INS_ENDBR64) {
        out->op_class = VDEC_OP_NOP;
        out->insn = VDEC_INS_NOP_;
    } else {
        out->op_class = VDEC_OP_OTHER;
    }
    cs_free(ci, n);
    return 1;
}

int vdec_decode(const BYTE *code, int max_len, VdecInsn *out)
{
    return vdec_decode_ex(code, max_len, out, g_vdec_force_builtin);
}

int vdec_capstone_active(void)
{
    return (!g_vdec_force_builtin && g_cs_mode == 1) ? 1 : 0;
}

const char *vdec_backend_name(void)
{
    return vdec_capstone_active() ? "capstone" : "builtin-smtdecoder";
}

#else

int g_vdec_force_builtin = 0;

int vdec_decode_ex(const BYTE *code, int max_len, VdecInsn *out, int force_builtin)
{
    (void)force_builtin;
    return vdec_decode_at(code, max_len, out);
}

int vdec_decode(const BYTE *code, int max_len, VdecInsn *out)
{
    return vdec_decode_at(code, max_len, out);
}

int vdec_capstone_active(void) { return 0; }

const char *vdec_backend_name(void) { return "builtin-smtdecoder"; }

#endif
