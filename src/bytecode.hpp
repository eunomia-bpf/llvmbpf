#pragma once

#include "ebpf_inst.h"

namespace bpftime
{
static inline bool is_jmp(const ebpf_inst &insn)
{
	return (insn.opcode & 0x07) == EBPF_CLS_JMP ||
	       (insn.opcode & 0x07) == EBPF_CLS_JMP32;
}

static inline bool is_call(const ebpf_inst &inst)
{
	return inst.opcode == EBPF_OP_CALL || inst.opcode == (EBPF_OP_CALL | 8);
}

// Local calls and long jumps use the signed 32-bit immediate.
inline int64_t branch_target(uint32_t pc, const ebpf_inst &inst)
{
	return int64_t(pc) + 1 +
	       (inst.opcode == EBPF_OP_JA_IMM || is_call(inst) ? inst.imm :
								 inst.offset);
}
} // namespace bpftime
