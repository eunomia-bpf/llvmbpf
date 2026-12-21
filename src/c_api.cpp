#include "llvmbpf_c.h"
#include "llvmbpf.hpp"
#include "bytecode.hpp"
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <exception>
#include <new>

struct llvmbpf_handle {
	bpftime::llvmbpf_vm vm;
	std::vector<uint8_t> object;
	bpftime::precompiled_ebpf_function entry = nullptr;
};

namespace
{
int fail(llvmbpf_error *error, int status, const char *message) noexcept
{
	if (error)
		std::snprintf(error->message, sizeof(error->message), "%s",
			      *message ? message : "VM operation failed");
	return status;
}

template <typename F> int boundary(llvmbpf_error *error, F fn) noexcept
{
	struct preserve_errno {
		int saved = errno;
		~preserve_errno()
		{
			errno = saved;
		}
	} guard;
	if (error)
		error->message[0] = '\0';
	try {
		return fn();
	} catch (const std::bad_alloc &e) {
		return fail(error, -ENOMEM, e.what());
	} catch (const std::exception &e) {
		return fail(error, -EIO, e.what());
	} catch (...) {
		return fail(error, -EIO, "Unknown native exception");
	}
}

int vm_error(llvmbpf_handle *h, llvmbpf_error *error, int status = -EIO)
{
	return fail(error, status, h->vm.get_error_message().c_str());
}

bool valid_data_opcode(const ebpf_inst &inst)
{
	const auto mode = inst.opcode & 0xe0;
	switch (inst.opcode & EBPF_CLS_MASK) {
	case EBPF_CLS_ALU:
	case EBPF_CLS_ALU64: {
		const auto op = inst.opcode & EBPF_ALU_OP_MASK;
		if (op == EBPF_ALU_OP_END)
			return (inst.opcode == EBPF_OP_LE ||
				inst.opcode == EBPF_OP_BE ||
				inst.opcode == EBPF_OP_BYTESWAP) &&
			       (inst.imm == 16 || inst.imm == 32 ||
				inst.imm == 64);
		if (op == EBPF_ALU_OP_NEG)
			return !(inst.opcode & EBPF_SRC_REG);
		return op < EBPF_ALU_OP_END;
	}
	case EBPF_CLS_LDX:
		return mode == EBPF_MODE_MEM || inst.opcode == EBPF_OP_LDXSB ||
		       inst.opcode == EBPF_OP_LDXSH ||
		       inst.opcode == EBPF_OP_LDXSW;
	case EBPF_CLS_ST:
	case EBPF_CLS_STX:
		return mode == EBPF_MODE_MEM ||
		       inst.opcode == EBPF_ATOMIC_OPCODE_32 ||
		       inst.opcode == EBPF_ATOMIC_OPCODE_64;
	default:
		return false;
	}
}

// A valid LDDW continuation has opcode zero, forbidden everywhere else.
// Check both forward and backward targets without forming out-of-range
// pointers.
int validate(const uint8_t *code, size_t len, llvmbpf_error *error)
{
	static_assert(sizeof(ebpf_inst) == 8);
	if (!code || !len || len % sizeof(ebpf_inst) ||
	    reinterpret_cast<uintptr_t>(code) % alignof(ebpf_inst))
		return fail(error, -EINVAL,
			    "Expected aligned eight-byte instructions");
	const auto count = len / sizeof(ebpf_inst);
	if (count > 1'000'000)
		return fail(error, -E2BIG, "Too many instructions");

	auto read = [&](size_t pc) {
		ebpf_inst inst;
		std::memcpy(&inst, code + pc * sizeof(inst), sizeof(inst));
		return inst;
	};
	auto valid_target = [&](int64_t target) {
		return target >= 0 && size_t(target) < count &&
		       read(target).opcode;
	};
	for (uint32_t pc = 0; pc < count; ++pc) {
		const auto inst = read(pc);
		auto invalid = [&](const char *reason) {
			return fail(error, -EINVAL,
				    (std::string(reason) + " at pc " +
				     std::to_string(pc))
					    .c_str());
		};
		if (inst.dst > 10 || inst.src > 10)
			return invalid("Invalid register");
		if (inst.opcode == EBPF_OP_LDDW) {
			if (inst.src > 6 || inst.offset || pc + 1 >= count)
				return invalid("Invalid LDDW");
			const auto next = read(pc + 1);
			if (next.opcode || next.dst || next.src || next.offset)
				return invalid("Invalid LDDW continuation");
			if (inst.src == 4 &&
			    !valid_target(int64_t(pc) + 1 + inst.imm))
				return invalid("Invalid LDDW code target");
			++pc;
		} else if (inst.opcode == EBPF_OP_EXIT) {
			if (inst.dst || inst.src || inst.offset || inst.imm)
				return invalid("Invalid exit");
			continue;
		} else if (bpftime::is_jmp(inst)) {
			const bool call = bpftime::is_call(inst);
			const auto op = inst.opcode & EBPF_JMP_OP_MASK;
			if (op > EBPF_MODE_JSLE || op == EBPF_MODE_EXIT ||
			    (op == EBPF_MODE_CALL && (!call || inst.src > 1)) ||
			    (op == EBPF_MODE_JA &&
			     (inst.opcode & EBPF_SRC_REG)))
				return invalid("Invalid jump opcode");
			if (call && (inst.dst || inst.offset))
				return invalid("Invalid call");
			if (op == EBPF_MODE_JA &&
			    (inst.dst || inst.src ||
			     (inst.opcode == EBPF_OP_JA ? inst.imm :
							  inst.offset)))
				return invalid("Invalid unconditional jump");
			if (call && inst.src == 0) {
				if (inst.imm < 0 || inst.imm >= MAX_EXT_FUNCS)
					return invalid("Invalid helper index");
			} else if (!valid_target(
					   bpftime::branch_target(pc, inst))) {
				return invalid("Invalid branch target");
			}
			if (op == EBPF_MODE_JA)
				continue;
		} else if (!valid_data_opcode(inst)) {
			return invalid("Invalid opcode");
		}
		if (pc + 1 == count)
			return invalid("Missing fallthrough instruction");
	}
	return 0;
}
} // namespace

extern "C" {
int llvmbpf_create(llvmbpf_handle **out, llvmbpf_error *error)
{
	return boundary(error, [&] {
		if (!out)
			return fail(error, -EINVAL, "Missing VM output");
		*out = nullptr;
		*out = new llvmbpf_handle;
		return 0;
	});
}

int llvmbpf_destroy(llvmbpf_handle *h, llvmbpf_error *error)
{
	return boundary(error, [&] {
		delete h;
		return 0;
	});
}

int llvmbpf_register_helper(llvmbpf_handle *h, uint32_t index, const char *name,
			    llvmbpf_helper helper, llvmbpf_error *error)
{
	return boundary(error, [&] {
		if (!h || !name || !helper)
			return fail(error, -EINVAL, "Missing VM or helper");
		if (h->entry)
			return fail(error, -EBUSY, "Already linked");
		int rc = h->vm.register_external_function(
			index, name, reinterpret_cast<void *>(helper));
		return rc ? vm_error(h, error, rc) : 0;
	});
}

int llvmbpf_set_lddw_handlers(llvmbpf_handle *h, llvmbpf_lddw_handlers handlers,
			      llvmbpf_error *error)
{
	return boundary(error, [&] {
		if (!h)
			return fail(error, -EINVAL, "Missing VM");
		if (h->entry)
			return fail(error, -EBUSY, "Already linked");
		h->vm.set_lddw_helpers(handlers.map_by_fd, handlers.map_by_idx,
				       handlers.map_val, handlers.var_addr,
				       handlers.code_addr);
		return 0;
	});
}

int llvmbpf_load_code(llvmbpf_handle *h, const uint8_t *code, size_t len,
		      llvmbpf_error *error)
{
	return boundary(error, [&] {
		if (!h)
			return fail(error, -EINVAL, "Missing VM");
		if (h->entry)
			return fail(error, -EBUSY, "Already linked");
		if (int rc = validate(code, len, error))
			return rc;
		int rc = h->vm.load_code(code, len);
		return rc ? vm_error(h, error, rc) : 0;
	});
}

int llvmbpf_compile_aot(llvmbpf_handle *h, const uint8_t **data, size_t *len,
			llvmbpf_error *error)
{
	return boundary(error, [&] {
		if (!h || !data || !len)
			return fail(error, -EINVAL,
				    "Missing VM or object output");
		*data = nullptr;
		*len = 0;
		auto object = h->vm.do_aot_compile();
		if (!object || object->empty())
			return vm_error(h, error);
		h->object = std::move(*object);
		*data = h->object.data();
		*len = h->object.size();
		return 0;
	});
}

int llvmbpf_compile(llvmbpf_handle *h, llvmbpf_error *error)
{
	return boundary(error, [&] {
		if (!h)
			return fail(error, -EINVAL, "Missing VM");
		if (!h->entry)
			h->entry = h->vm.compile().value_or(nullptr);
		return h->entry ? 0 : vm_error(h, error);
	});
}

int llvmbpf_load_aot_object(llvmbpf_handle *h, const uint8_t *data, size_t len,
			    llvmbpf_error *error)
{
	return boundary(error, [&] {
		if (!h || !data || !len || len > PTRDIFF_MAX)
			return fail(error, -EINVAL,
				    "Missing VM or invalid object");
		if (h->entry)
			return fail(error, -EBUSY, "Already linked");
		auto fn = h->vm.load_aot_object(
			std::vector<uint8_t>(data, data + len));
		h->entry = fn.value_or(nullptr);
		return h->entry ? 0 : vm_error(h, error);
	});
}

int llvmbpf_exec(llvmbpf_handle *h, void *mem, size_t len, uint64_t *result,
		 llvmbpf_error *error) noexcept
{
	if (!h || !result || (!mem && len)) {
		if (error)
			*error = { "Invalid execution argument" };
		return -EINVAL;
	}
	const auto entry = h->entry;
	if (!entry) {
		if (error)
			*error = { "VM is not linked" };
		return -EINVAL;
	}
	if (error)
		error->message[0] = '\0';
	*result = entry(mem, len);
	return 0;
}
}
