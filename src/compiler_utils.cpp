#include "compiler_utils.hpp"

namespace bpftime
{
/// Get the source representation of certain ALU operands
llvm::Value *emitLoadALUSource(const ebpf_inst &inst, llvm::Value **regs,
			       llvm::IRBuilder<> &builder)
{
	int srcTy = inst.opcode & 0x08;
	int code = inst.opcode & 0xf0;
	llvm::Value *src_val;
	if ((inst.opcode & 0x07) == EBPF_CLS_ALU64) {
		if (srcTy == EBPF_SRC_IMM) {
			src_val =
				builder.getInt64((uint64_t)((int64_t)inst.imm));
		} else {
			src_val = builder.CreateLoad(builder.getInt64Ty(),
						     regs[inst.src]);
		}
	} else {
		if (srcTy == EBPF_SRC_IMM) {
			src_val = builder.getInt32(inst.imm);
		} else {
			// Registers are 64bits, so we need to
			// truncate them
			src_val = builder.CreateTrunc(
				builder.CreateLoad(builder.getInt64Ty(),
						   regs[inst.src]),
				builder.getInt32Ty());
		}
	}
	return src_val;
}

llvm::Value *emitLoadALUDest(const ebpf_inst &inst, llvm::Value **regs,
			     llvm::IRBuilder<> &builder, bool dstAlways64)
{
	if (((inst.opcode & 0x07) == EBPF_CLS_ALU64) || dstAlways64) {
		return builder.CreateLoad(builder.getInt64Ty(), regs[inst.dst]);
	} else {
		return builder.CreateLoad(builder.getInt32Ty(), regs[inst.dst]);
	}
}

void emitStoreALUResult(const ebpf_inst &inst, llvm::Value **regs,
			llvm::IRBuilder<> &builder, llvm::Value *result)
{
	if ((inst.opcode & 0x07) == EBPF_CLS_ALU64) {
		builder.CreateStore(result, regs[inst.dst]);
	} else {
		// For 32-bit ALU operations, clear the
		// upper 32bits of the 64-bit register
		builder.CreateStore(builder.CreateZExt(result,
						       builder.getInt64Ty()),
				    regs[inst.dst]);
	}
}
llvm::Expected<llvm::Value *>
emitALUEndianConversion(const ebpf_inst &inst, llvm::IRBuilder<> &builder,
			llvm::Value *dst_val)
{
	if (inst.imm != 16 && inst.imm != 32 && inst.imm != 64) {
		return llvm::make_error<llvm::StringError>(
			"Unexpected endian size: " + std::to_string(inst.imm),
			llvm::inconvertibleErrorCode());
	}
	// ALU64 marks convert between host endian and the opposite
	// endian

	bool need_reverse = false;

	if (is_alu64(inst)) {
		need_reverse = true;
	} else {
		if ((inst.opcode & 0x08) == 0x08) {
			need_reverse = true;
		}
	}
	//  Convert to big endian
	if (need_reverse) {
		// Split bytes of the dst register
		std::vector<llvm::Value *> bytes;

		for (int i = 0; i < inst.imm; i += 8) {
			bytes.push_back(builder.CreateAnd(
				builder.CreateLShr(dst_val,
						   llvm::ConstantInt::get(
							   dst_val->getType(),
							   i)),
				llvm::ConstantInt::get(dst_val->getType(),
						       0xff)));
		}
		// Merge these bytes together, with
		// reversed order
		llvm::Value *last = nullptr;
		for (auto val : bytes) {
			if (last == nullptr) {
				last = val;
			} else {
				last = builder.CreateOr(
					builder.CreateShl(
						last,
						llvm::ConstantInt::get(
							last->getType(), 8)),
					val);
			}
		}
		return last;
	} else {
		// We haven't take cast to little endian
		// into consideration, because we only
		// like little-endian machines
		// Truncation is needed
		if (inst.imm == 16) {
			return builder.CreateTrunc(dst_val,
						   builder.getInt16Ty());
		} else if (inst.imm == 32) {
			return builder.CreateTrunc(dst_val,
						   builder.getInt32Ty());
		} else
			return dst_val;
	}
}

void emitALUWithDstAndSrc(
	const ebpf_inst &inst, llvm::IRBuilder<> &builder, llvm::Value **regs,
	std::function<llvm::Value *(llvm::Value *, llvm::Value *)> func)
{
	using namespace llvm;
	Value *dst_val = emitLoadALUDest(inst, &regs[0], builder, false);
	Value *src_val = emitLoadALUSource(inst, &regs[0], builder);
	Value *result = func(dst_val, src_val);
	emitStoreALUResult(inst, regs, builder, result);
}

llvm::Value *emitStoreLoadingSrc(const ebpf_inst &inst,
				 llvm::IRBuilder<> &builder, llvm::Value **regs)
{
	if ((inst.opcode & 0x07) == EBPF_CLS_STX) {
		return builder.CreateLoad(builder.getInt64Ty(), regs[inst.src]);
	} else {
		return builder.getInt64(inst.imm);
	}
}

void emitStoreWritingResult(const ebpf_inst &inst, llvm::IRBuilder<> &builder,
			    llvm::Value **regs, llvm::Value *result)
{
	builder.CreateStore(
		result, builder.CreateGEP(builder.getInt8Ty(),
					  builder.CreateLoad(builder.getPtrTy(),
							     regs[inst.dst]),
					  { builder.getInt64(inst.offset) }));
}

void emitStore(const ebpf_inst &inst, llvm::IRBuilder<> &builder,
	       llvm::Value **regs, llvm::IntegerType *destTy)
{
	using namespace llvm;
	Value *src = emitStoreLoadingSrc(inst, builder, &regs[0]);

	Value *result = builder.CreateTrunc(src, destTy);
	emitStoreWritingResult(inst, builder, &regs[0], result);
}

std::tuple<llvm::Value *, llvm::Value *, llvm::Value *>
emitJmpLoadSrcAndDstAndZero(const ebpf_inst &inst, llvm::Value **regs,
			    llvm::IRBuilder<> &builder)
{
	int regSrc = (inst.opcode & 0x8) == 0x8;
	using namespace llvm;
	Value *src, *dst, *zero;
	if ((inst.opcode & 0x07) == 0x06) {
		// JMP32
		if (regSrc) {
			src = builder.CreateLoad(builder.getInt32Ty(),
						 regs[inst.src]);
		} else {
			src = builder.getInt32(inst.imm);
		}
		dst = builder.CreateLoad(builder.getInt32Ty(), regs[inst.dst]);
		zero = builder.getInt32(0);
	} else {
		// JMP64
		if (regSrc) {
			src = builder.CreateLoad(builder.getInt64Ty(),
						 regs[inst.src]);
		} else {
			src = builder.getInt64(inst.imm);
		}
		dst = builder.CreateLoad(builder.getInt64Ty(), regs[inst.dst]);
		zero = builder.getInt64(0);
	}
	return { src, dst, zero };
}

llvm::Expected<llvm::BasicBlock *>
loadJmpDstBlock(uint32_t pc, const ebpf_inst &inst,
		const std::map<uint32_t, llvm::BasicBlock *> &instBlocks,
		bool useOffset)
{
	SPDLOG_TRACE("pc {} request jump to {}", pc,
		     (int64_t)pc + 1 + (useOffset ? inst.offset : inst.imm));
	uint32_t dstBlkId = pc + 1 + (useOffset ? inst.offset : inst.imm);
	if (auto itr = instBlocks.find(dstBlkId); itr != instBlocks.end()) {
		return itr->second;
	} else {
		return llvm::make_error<llvm::StringError>(
			"Instruction at pc=" + std::to_string(pc) +
				" is going to jump to an illegal position " +
				std::to_string(dstBlkId),
			llvm::inconvertibleErrorCode());
	}
}

llvm::Expected<llvm::BasicBlock *>
loadCallDstBlock(uint32_t pc, const ebpf_inst &inst,
		 const std::map<uint32_t, llvm::BasicBlock *> &instBlocks)
{
	uint32_t dstBlkId = pc + 1 + inst.imm;
	if (auto itr = instBlocks.find(dstBlkId); itr != instBlocks.end()) {
		return itr->second;
	} else {
		return llvm::make_error<llvm::StringError>(
			"Instruction at pc=" + std::to_string(pc) +
				" is going to jump to an illegal position " +
				std::to_string(dstBlkId),
			llvm::inconvertibleErrorCode());
	}
}

llvm::Expected<llvm::BasicBlock *>
loadJmpNextBlock(uint32_t pc, const ebpf_inst &inst,
		 const std::map<uint32_t, llvm::BasicBlock *> &instBlocks)
{
	uint32_t nextBlkId = pc + 1;
	if (auto itr = instBlocks.find(nextBlkId); itr != instBlocks.end()) {
		return itr->second;
	} else {
		return llvm::make_error<llvm::StringError>(
			"Instruction at pc=" + std::to_string(pc) +
				" is going to jump to an illegal position " +
				std::to_string(nextBlkId),
			llvm::inconvertibleErrorCode());
	}
}

llvm::Expected<std::pair<llvm::BasicBlock *, llvm::BasicBlock *> >
localJmpDstAndNextBlk(uint32_t pc, const ebpf_inst &inst,
		      const std::map<uint32_t, llvm::BasicBlock *> &instBlocks)
{
	if (auto dst = loadJmpDstBlock(pc, inst, instBlocks, true); dst) {
		if (auto next = loadJmpNextBlock(pc, inst, instBlocks); next) {
			return std::make_pair(dst.get(), next.get());
		} else {
			return next.takeError();
		}
	} else {
		return dst.takeError();
	}
}

llvm::Value *emitLDXLoadingAddr(llvm::IRBuilder<> &builder, llvm::Value **regs,
				const ebpf_inst &inst)
{
	// [rX + OFFSET]
	return builder.CreateGEP(builder.getInt8Ty(),
				 builder.CreateLoad(builder.getPtrTy(),
						    regs[inst.src]),
				 { builder.getInt64(inst.offset) });
}

void emitLDXStoringResult(llvm::IRBuilder<> &builder, llvm::Value **regs,
			  const ebpf_inst &inst, llvm::Value *result,
			  bool sign_extend)
{
	// Extend the loaded value to 64bits, then store it into
	// the register
	llvm::Value *extended =
		sign_extend ? builder.CreateSExt(result, builder.getInt64Ty()) :
			      builder.CreateZExt(result, builder.getInt64Ty());
	builder.CreateStore(extended, regs[inst.dst]);
}

void emitLoadX(llvm::IRBuilder<> &builder, llvm::Value **regs,
	       const ebpf_inst &inst, llvm::IntegerType *srcTy,
	       bool sign_extend)
{
	using namespace llvm;
	Value *addr = emitLDXLoadingAddr(builder, &regs[0], inst);
	Value *result = builder.CreateLoad(srcTy, addr);
	emitLDXStoringResult(builder, &regs[0], inst, result, sign_extend);
}

llvm::Expected<int> emitCondJmpWithDstAndSrc(
	llvm::IRBuilder<> &builder, uint32_t pc, const ebpf_inst &inst,
	const std::map<uint32_t, llvm::BasicBlock *> &instBlocks,
	llvm::Value **regs,
	std::function<llvm::Value *(llvm::Value *, llvm::Value *)> func)
{
	if (auto ret = localJmpDstAndNextBlk(pc, inst, instBlocks); ret) {
		auto [dstBlk, nextBlk] = ret.get();
		auto [src, dst, _] =
			emitJmpLoadSrcAndDstAndZero(inst, &regs[0], builder);
		builder.CreateCondBr(func(dst, src), dstBlk, nextBlk);
		return 0;
	} else {
		return ret.takeError();
	}
}

llvm::Expected<int>
emitExtFuncCall(llvm::IRBuilder<> &builder, const ebpf_inst &inst,
		std::map<std::string, llvm::Function *> &extFunc,
		llvm::Value **regs, llvm::FunctionType *helperFuncTy,
		uint32_t pc, llvm::BasicBlock *exitBlk,
		bool allow_implicit_external, bool kernel_compatible_mode)
{
	auto funcNameToCall = ext_func_sym(inst.imm);
	auto itr = extFunc.find(funcNameToCall);
	if (itr == extFunc.end() && allow_implicit_external) {
		auto *module = builder.GetInsertBlock()->getModule();
		assert(module != nullptr);
		auto *decl = module->getFunction(funcNameToCall);
		if (!decl) {
			decl = llvm::Function::Create(helperFuncTy,
						      llvm::Function::ExternalLinkage,
						      funcNameToCall, module);
		}
		itr = extFunc.emplace(funcNameToCall, decl).first;
	}
	if (itr != extFunc.end()) {
		SPDLOG_DEBUG("Emitting ext func call to {} name {} at pc {}",
			     inst.imm, funcNameToCall, pc);
		auto callInst = builder.CreateCall(
			helperFuncTy, itr->second,
			{
				builder.CreateLoad(builder.getInt64Ty(),
						   regs[1]),
				builder.CreateLoad(builder.getInt64Ty(),
						   regs[2]),
				builder.CreateLoad(builder.getInt64Ty(),
						   regs[3]),
				builder.CreateLoad(builder.getInt64Ty(),
						   regs[4]),
				builder.CreateLoad(builder.getInt64Ty(),
						   regs[5]),

			});

		// Kernel verifier models bpf_tail_call() as RET_VOID: the helper may
		// not return, and on the fallthrough path R0 must remain unreadable
		// until the original program writes it. Storing the synthetic call
		// result into regs[0] or forcing a shared exit block introduces an
		// invalid R0 read in round-tripped programs.
		if (!(kernel_compatible_mode && inst.imm == 12)) {
			builder.CreateStore(callInst, regs[0]);
		}

		// The userspace llvmbpf runtime does not implement real kernel tail
		// calls, so keep the historical "exit after helper 12" behavior there.
		if (inst.imm == 12 && !kernel_compatible_mode) {
			builder.CreateBr(exitBlk);
		}
		return 0;
	} else {
		return llvm::make_error<llvm::StringError>(
			"Ext func not found: " + funcNameToCall,
			llvm::inconvertibleErrorCode());
	}
}
void emitAtomicBinOp(llvm::IRBuilder<> &builder, llvm::Value **regs,
		     llvm::AtomicRMWInst::BinOp op, const ebpf_inst &inst,
		     bool is64, bool is_fetch)
{
	// Kernel ordering (Documentation/atomic_t.txt): RMW operations with
	// no return value are unordered, while RMW operations that return the
	// old value (the *_fetch family and xchg) are fully ordered. BPF
	// lowers FETCH/XCHG to those fully ordered primitives, so emit
	// sequentially-consistent ordering for is_fetch and leave the
	// no-return operations monotonic to match the unordered kernel calls.
	const auto ordering = is_fetch ?
				     llvm::AtomicOrdering::SequentiallyConsistent :
				     llvm::AtomicOrdering::Monotonic;
	auto oldValue = builder.CreateAtomicRMW(
		op,
		builder.CreateGEP(builder.getInt8Ty(),
				  builder.CreateLoad(builder.getPtrTy(),
						     regs[inst.dst]),
				  { builder.getInt64(inst.offset) }),
		is64 ? builder.CreateLoad(builder.getInt64Ty(),
					 regs[inst.src]) :
		       builder.CreateTrunc(
			       builder.CreateLoad(builder.getInt64Ty(),
						  regs[inst.src]),
			       builder.getInt32Ty()),
		llvm::MaybeAlign(is64 ? 8 : 4), ordering);
	if (is_fetch) {
		if (is64) {
			builder.CreateStore(oldValue, regs[inst.src]);
		} else {
			// For 32-bit atomics, zero-extend the fetched value to 64 bits
			// before storing into the 64-bit register slot to preserve
			// eBPF register semantics.
			auto zextOldValue =
				builder.CreateZExt(oldValue, builder.getInt64Ty());
			builder.CreateStore(zextOldValue, regs[inst.src]);
		}
	}
}

} // namespace bpftime
