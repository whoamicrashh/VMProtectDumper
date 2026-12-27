#ifndef VM_SYNTH_H
#define VM_SYNTH_H











#include "vmpdevirt.h"



#define VS_VMP1_RVA        0x10000
#define VS_VMP1_VSIZE      0x10000
#define VS_VMP1_RAW_OFF    0x3000
#define VS_VMP1_RAW_SIZE   0xC000

#define VS_CTX_OFF         0x0000
#define VS_FLAG_EQ_OFF     0x100
#define VS_FLAG_LT_OFF     0x101
#define VS_INPUT_OFF       0x1000
#define VS_OUTPUT_OFF      0x1800
#define VS_CALLCNT_OFF     0x1808
#define VS_BYTECODE_OFF    0x2000
#define VS_ENTRY_OFF       0x3F00
#define VS_HANDLERS_OFF    0x4000
#define VS_TABLE_OFF       0x8000
#define VS_VSTACK_TOP_OFF  0xB000

#define VS_VIP_REG         6
#define VS_VSP_REG         7
#define VS_CTX_REG         14
#define VS_BASE_REG        15

#define VS_N_HANDLERS      17
#define VS_TABLE_ENTRIES   256

#define VS_Y_RVA           0x1b93000
#define VS_Y_RAW_OFF       0xF000
#define VS_Y_RAW_SIZE      0x2ADAA00
#define VS_Y_VSIZE         0x2ADD000
#define VS_HT_RVA          0x466d000

#define VS_IMAGE_BASE      0x140000000ULL
#define VS_VMP1_BASE       (VS_IMAGE_BASE + VS_VMP1_RVA)

#define VS_SEL_PUSH_IMM32  0x01
#define VS_SEL_PUSH_CTX    0x02
#define VS_SEL_POP_CTX     0x03
#define VS_SEL_VADD        0x04
#define VS_SEL_VXOR        0x05
#define VS_SEL_VSUB        0x06
#define VS_SEL_VAND        0x07
#define VS_SEL_VMUL        0x08
#define VS_SEL_LOAD8       0x09
#define VS_SEL_STORE64     0x0A
#define VS_SEL_VCMP        0x0B
#define VS_SEL_BRANCH_NE   0x0C
#define VS_SEL_BRANCH_LT   0x0D
#define VS_SEL_BRANCH_JMP  0x0E
#define VS_SEL_VCALL       0x0F
#define VS_SEL_ADD_VSP     0x10
#define VS_SEL_VMEXIT      0x11




DWORD64 vs_expected_result(const BYTE input[16]);


DWORD64 vs_expected_result_for(const BYTE input[16]);



int vs_build_target(const char *out_path, const BYTE input[16]);


void vs_build_vm(BYTE *img, const BYTE input[16]);


DWORD64 vs_bytecode_va(void);
DWORD64 vs_input_va(void);
DWORD64 vs_output_va(void);

#endif
