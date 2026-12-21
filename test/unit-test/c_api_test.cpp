#include "llvmbpf_c.h"
#include "llvmbpf.hpp"
#include "ebpf_inst.h"
#include <catch2/catch_test_macros.hpp>
#include <cerrno>
#include <initializer_list>
#include <new>
#include <stdexcept>
#include <string>
#include <vector>

namespace
{
struct CApi {
	llvmbpf_handle *vm = nullptr;
	llvmbpf_error error{};

	CApi()
	{
		REQUIRE(llvmbpf_create(&vm, &error) == 0);
	}
	~CApi()
	{
		llvmbpf_destroy(vm, nullptr);
	}

	int load(std::initializer_list<ebpf_inst> code)
	{
		return llvmbpf_load_code(
			vm, reinterpret_cast<const uint8_t *>(code.begin()),
			code.size() * sizeof(ebpf_inst), &error);
	}
};
} // namespace

TEST_CASE_METHOD(CApi,
		 "C boundary preserves errno and reports relocation failures")
{
	REQUIRE(load({ { EBPF_OP_LDDW, 0, 1, 0, 7 }, {}, { EBPF_OP_EXIT } }) ==
		0);
	llvmbpf_lddw_handlers handlers{};
	std::string expected;
	SECTION("standard exception")
	{
		expected = "map unavailable";
		handlers.map_by_fd = [](uint32_t) -> uint64_t {
			errno = ENOENT;
			throw std::runtime_error("map unavailable");
		};
	}
	SECTION("nonstandard exception")
	{
		expected = "Unknown compilation or linking error";
		handlers.map_by_fd = [](uint32_t) -> uint64_t {
			errno = EIO;
			throw 42;
		};
	}
	REQUIRE(llvmbpf_set_lddw_handlers(vm, handlers, &error) == 0);
	REQUIRE(llvmbpf_compile(vm, &error) == -EIO);
	REQUIRE(error.message == expected);
	const uint8_t *data = nullptr;
	size_t size = 0;
	errno = EDOM;
	int status = llvmbpf_compile_aot(vm, &data, &size, &error);
	int saved = errno;
	REQUIRE(saved == EDOM);
	REQUIRE(status == -EIO);
	REQUIRE(error.message == expected);
	REQUIRE(data == nullptr);
	REQUIRE(size == 0);

	handlers.map_by_fd = [](uint32_t fd) -> uint64_t {
		errno = ERANGE;
		return fd;
	};
	REQUIRE(llvmbpf_set_lddw_handlers(vm, handlers, &error) == 0);
	errno = EDOM;
	status = llvmbpf_compile_aot(vm, &data, &size, &error);
	saved = errno;
	REQUIRE(saved == EDOM);
	REQUIRE(status == 0);
	REQUIRE(error.message[0] == '\0');
	REQUIRE(data != nullptr);
	REQUIRE(size > 0);
}

static_assert(noexcept(llvmbpf_exec(nullptr, nullptr, 0, nullptr, nullptr)));

TEST_CASE_METHOD(
	CApi, "C execution requires a linked entry and leaves errno to helpers")
{
	uint64_t result = 0;
	auto helper = [](uint64_t, uint64_t len, uint64_t, uint64_t,
			 uint64_t) -> uint64_t {
		if (len)
			errno = EAGAIN;
		return 42;
	};
	REQUIRE(llvmbpf_register_helper(vm, 7, "helper", helper, &error) == 0);
	const ebpf_inst code[] = {
		{ EBPF_OP_MOV64_IMM, 3 }, { EBPF_OP_MOV64_IMM, 4 },
		{ EBPF_OP_MOV64_IMM, 5 }, { EBPF_OP_CALL, 0, 0, 0, 7 },
		{ EBPF_OP_EXIT },
	};
	REQUIRE(llvmbpf_load_code(vm, reinterpret_cast<const uint8_t *>(code),
				  sizeof(code), &error) == 0);

	errno = EDOM;
	int status = llvmbpf_exec(vm, nullptr, 0, &result, &error);
	int saved = errno;
	REQUIRE(status == -EINVAL);
	REQUIRE(saved == EDOM);
	REQUIRE(error.message[0] != '\0');
	REQUIRE(result == 0);

	SECTION("JIT")
	{
		REQUIRE(llvmbpf_compile(vm, &error) == 0);
	}
	SECTION("AOT")
	{
		const uint8_t *data = nullptr;
		size_t size = 0;
		REQUIRE(llvmbpf_compile_aot(vm, &data, &size, &error) == 0);
		REQUIRE(llvmbpf_exec(vm, nullptr, 0, &result, nullptr) ==
			-EINVAL);
		// A separate loader has no binding for helper 7.
		CApi unbound;
		REQUIRE(llvmbpf_load_aot_object(unbound.vm, data, size,
						&error) == -EIO);
		REQUIRE(error.message[0] != '\0');
		REQUIRE(llvmbpf_load_aot_object(vm, data, size, &error) == 0);
	}

	// Both linking paths freeze the VM. Recompiling reuses its entry.
	const auto *bytes = reinterpret_cast<const uint8_t *>(code);
	REQUIRE(llvmbpf_register_helper(vm, 8, "other", helper, &error) ==
		-EBUSY);
	REQUIRE(llvmbpf_set_lddw_handlers(vm, {}, &error) == -EBUSY);
	REQUIRE(llvmbpf_load_code(vm, bytes, sizeof(code), &error) == -EBUSY);
	REQUIRE(llvmbpf_load_aot_object(vm, bytes, sizeof(code), &error) ==
		-EBUSY);
	REQUIRE(std::string(error.message) == "Already linked");
	REQUIRE(llvmbpf_compile(vm, &error) == 0);
	REQUIRE(error.message[0] == '\0');
	REQUIRE(llvmbpf_exec(nullptr, nullptr, 0, &result, nullptr) == -EINVAL);
	REQUIRE(llvmbpf_exec(vm, nullptr, 0, nullptr, nullptr) == -EINVAL);
	REQUIRE(llvmbpf_exec(vm, nullptr, 1, &result, &error) == -EINVAL);
	REQUIRE(std::string(error.message) == "Invalid execution argument");
	errno = EDOM;
	status = llvmbpf_exec(vm, nullptr, 0, &result, &error);
	saved = errno;
	REQUIRE(status == 0);
	REQUIRE(saved == EDOM);
	REQUIRE(result == 42);
	REQUIRE(error.message[0] == '\0');

	uint8_t byte = 0;
	errno = EDOM;
	status = llvmbpf_exec(vm, &byte, 1, &result, nullptr);
	saved = errno;
	REQUIRE(status == 0);
	REQUIRE(saved == EAGAIN);
}

TEST_CASE_METHOD(CApi,
		 "C loader checks byte count and alignment before decoding")
{
	alignas(ebpf_inst) uint8_t bytes[sizeof(ebpf_inst) + 1]{};
	REQUIRE(llvmbpf_load_code(vm, nullptr, 8, &error) == -EINVAL);
	REQUIRE(llvmbpf_load_code(vm, bytes, 0, &error) == -EINVAL);
	REQUIRE(llvmbpf_load_code(vm, bytes, 7, &error) == -EINVAL);
	REQUIRE(llvmbpf_load_code(vm, bytes + 1, 8, &error) == -EINVAL);
	REQUIRE(std::string(error.message) ==
		"Expected aligned eight-byte instructions");

	std::vector<ebpf_inst> oversized(1'000'001);
	REQUIRE(llvmbpf_load_code(
			vm, reinterpret_cast<const uint8_t *>(oversized.data()),
			oversized.size() * sizeof(ebpf_inst),
			&error) == -E2BIG);
	REQUIRE(std::string(error.message) == "Too many instructions");
}

TEST_CASE_METHOD(
	CApi,
	"C loader reports the offending pc and preserves the last good program")
{
	const ebpf_inst ret{ EBPF_OP_EXIT };
	const ebpf_inst mov{ EBPF_OP_MOV64_IMM, 0, 0, 0, 42 };
	const ebpf_inst wide{ EBPF_OP_LDDW };
	REQUIRE(load({ mov, ret }) == 0);
	auto reject = [&](std::initializer_list<ebpf_inst> code,
			  const char *reason, int pc = 0) {
		CAPTURE(reason, pc, int(code.begin()[pc].opcode));
		REQUIRE(load(code) == -EINVAL);
		REQUIRE(error.message ==
			std::string(reason) + " at pc " + std::to_string(pc));
	};

	reject({ { EBPF_OP_MOV64_IMM, 11 }, ret }, "Invalid register");
	reject({ { EBPF_OP_MOV64_REG, 0, 11 }, ret }, "Invalid register");
	reject({ mov, wide }, "Invalid LDDW", 1);
	reject({ { EBPF_OP_LDDW, 0, 7 }, {}, ret }, "Invalid LDDW");
	reject({ { EBPF_OP_LDDW, 0, 0, 1 }, {}, ret }, "Invalid LDDW");
	reject({ wide, ret }, "Invalid LDDW continuation");
	reject({ wide, { 0, 1 }, ret }, "Invalid LDDW continuation");
	reject({ wide, { 0, 0, 1 }, ret }, "Invalid LDDW continuation");
	reject({ wide, { 0, 0, 0, 1 }, ret }, "Invalid LDDW continuation");
	reject({ { EBPF_OP_LDDW, 0, 4 }, {}, ret }, "Invalid LDDW code target");
	reject({ { EBPF_OP_LDDW, 0, 4, 0, INT32_MAX }, {}, ret },
	       "Invalid LDDW code target");
	reject({ wide, {} }, "Missing fallthrough instruction", 1);
	reject({ mov }, "Missing fallthrough instruction");
	reject({ { EBPF_OP_EXIT, 1 } }, "Invalid exit");
	reject({ { EBPF_OP_EXIT, 0, 1 } }, "Invalid exit");
	reject({ { EBPF_OP_EXIT, 0, 0, 1 } }, "Invalid exit");
	reject({ mov, { EBPF_OP_EXIT, 0, 0, 0, 1 } }, "Invalid exit", 1);

	for (uint8_t op :
	     { EBPF_OP_JA | EBPF_SRC_REG, EBPF_MODE_EXIT | EBPF_CLS_JMP32,
	       EBPF_MODE_CALL | EBPF_CLS_JMP32, 0xf5 })
		reject({ { op }, ret }, "Invalid jump opcode");
	reject({ { EBPF_OP_CALL, 0, 2 }, ret }, "Invalid jump opcode");
	reject({ { EBPF_OP_CALL, 1 }, ret }, "Invalid call");
	reject({ { EBPF_OP_CALL, 0, 0, 1 }, ret }, "Invalid call");
	reject({ { EBPF_OP_JA, 1 }, ret }, "Invalid unconditional jump");
	reject({ { EBPF_OP_JA, 0, 1 }, ret }, "Invalid unconditional jump");
	reject({ { EBPF_OP_JA, 0, 0, 0, 1 }, ret },
	       "Invalid unconditional jump");
	reject({ { EBPF_OP_JA_IMM, 0, 0, 1 }, ret },
	       "Invalid unconditional jump");
	for (int id : { -1, MAX_EXT_FUNCS })
		reject({ { EBPF_OP_CALL, 0, 0, 0, id }, ret },
		       "Invalid helper index");

	reject({ { EBPF_OP_JA, 0, 0, -2 }, ret }, "Invalid branch target");
	reject({ { EBPF_OP_JEQ_IMM, 0, 0, 1 }, ret }, "Invalid branch target");
	reject({ { EBPF_OP_JA_IMM, 0, 0, 0, INT32_MIN }, ret },
	       "Invalid branch target");
	for (int offset : { -2, 1, INT32_MAX })
		reject({ { EBPF_OP_CALL, 0, 1, 0, offset }, ret },
		       "Invalid branch target");
	// Branches in either direction must skip the high half of LDDW.
	reject({ { EBPF_OP_JA, 0, 0, 1 }, wide, {}, ret },
	       "Invalid branch target");
	reject({ wide, {}, { EBPF_OP_JA, 0, 0, -2 }, ret },
	       "Invalid branch target", 2);
	reject({ { EBPF_OP_CALL, 0, 1, 0, 1 }, wide, {}, ret },
	       "Invalid branch target");

	for (uint8_t op :
	     { 0, 0xff, EBPF_CLS_LDX, EBPF_CLS_ST, EBPF_CLS_STX,
	       EBPF_OP_NEG | EBPF_SRC_REG, EBPF_OP_BYTESWAP | EBPF_SRC_REG })
		reject({ { op }, ret }, "Invalid opcode");
	reject({ { EBPF_OP_BE, 0, 0, 0, 8 }, ret }, "Invalid opcode");

	REQUIRE(llvmbpf_compile(vm, &error) == 0);
	REQUIRE(error.message[0] == '\0');
	uint64_t result = 0;
	REQUIRE(llvmbpf_exec(vm, nullptr, 0, &result, &error) == 0);
	REQUIRE(result == 42);
}

TEST_CASE_METHOD(CApi,
		 "C loader accepts supported data opcodes and in-range targets")
{
	// Check the encodings without executing these instructions.
	REQUIRE(load({ { EBPF_OP_LE, 0, 0, 0, 16 },
		       { EBPF_OP_BE, 0, 0, 0, 32 },
		       { EBPF_OP_BYTESWAP, 0, 0, 0, 64 },
		       { EBPF_OP_NEG64 },
		       { EBPF_OP_LDXW },
		       { EBPF_OP_LDXSB },
		       { EBPF_OP_LDXSH },
		       { EBPF_OP_LDXSW },
		       { EBPF_OP_STW },
		       { EBPF_OP_STXW },
		       { EBPF_ATOMIC_OPCODE_32 },
		       { EBPF_ATOMIC_OPCODE_64 },
		       { EBPF_OP_EXIT } }) == 0);
	REQUIRE(load({ { EBPF_OP_CALL, 0, 1, 0, 1 },
		       { EBPF_OP_EXIT },
		       { EBPF_OP_JA_IMM, 0, 0, 0, 1 },
		       { EBPF_OP_EXIT },
		       { EBPF_OP_JA, 0, 0, -2 } }) == 0);
}

TEST_CASE_METHOD(
	CApi,
	"C API rejects missing arguments and invalid helper registrations")
{
	auto helper = [](uint64_t, uint64_t, uint64_t, uint64_t,
			 uint64_t) -> uint64_t { return 1; };
	REQUIRE(llvmbpf_create(nullptr, &error) == -EINVAL);
	REQUIRE(std::string(error.message) == "Missing VM output");
	REQUIRE(llvmbpf_destroy(nullptr, &error) == 0);
	REQUIRE(error.message[0] == '\0');
	REQUIRE(llvmbpf_register_helper(nullptr, 0, "f", helper, &error) ==
		-EINVAL);
	REQUIRE(llvmbpf_register_helper(vm, 0, nullptr, helper, &error) ==
		-EINVAL);
	REQUIRE(llvmbpf_register_helper(vm, 0, "f", nullptr, &error) ==
		-EINVAL);
	REQUIRE(llvmbpf_register_helper(vm, MAX_EXT_FUNCS, "f", helper,
					&error) == -E2BIG);
	REQUIRE(std::string(error.message) == "Index too large");
	REQUIRE(llvmbpf_register_helper(vm, 0, "f", helper, &error) == 0);
	REQUIRE(error.message[0] == '\0');
	REQUIRE(llvmbpf_register_helper(vm, 0, "f", helper, &error) == -EEXIST);
	REQUIRE(std::string(error.message) == "Already defined");
	REQUIRE(llvmbpf_set_lddw_handlers(nullptr, {}, &error) == -EINVAL);
	REQUIRE(llvmbpf_load_code(nullptr, nullptr, 0, &error) == -EINVAL);
	REQUIRE(llvmbpf_compile(nullptr, nullptr) == -EINVAL);

	const uint8_t byte = 0;
	const uint8_t *data = &byte;
	size_t size = 1;
	REQUIRE(llvmbpf_compile_aot(nullptr, &data, &size, &error) == -EINVAL);
	REQUIRE(llvmbpf_compile_aot(vm, nullptr, &size, &error) == -EINVAL);
	REQUIRE(llvmbpf_compile_aot(vm, &data, nullptr, &error) == -EINVAL);
	REQUIRE(llvmbpf_load_aot_object(nullptr, &byte, 1, &error) == -EINVAL);
	REQUIRE(llvmbpf_load_aot_object(vm, nullptr, 1, &error) == -EINVAL);
	REQUIRE(llvmbpf_load_aot_object(vm, &byte, 0, &error) == -EINVAL);
	REQUIRE(llvmbpf_load_aot_object(vm, &byte, SIZE_MAX, &error) ==
		-EINVAL);
}

TEST_CASE_METHOD(
	CApi,
	"C API reports failed compilation and linking without publishing an entry")
{
	const uint8_t invalid[] = { 0, 1, 2, 3 };
	const uint8_t *data = invalid;
	size_t size = sizeof(invalid);
	REQUIRE(llvmbpf_compile(vm, &error) == -EIO);
	REQUIRE(std::string(error.message) == "No instructions provided");
	REQUIRE(llvmbpf_compile_aot(vm, &data, &size, &error) == -EIO);
	REQUIRE(std::string(error.message) == "No instructions provided");
	REQUIRE(data == nullptr);
	REQUIRE(size == 0);
	REQUIRE(llvmbpf_load_aot_object(vm, invalid, sizeof(invalid), &error) ==
		-EIO);
	REQUIRE(std::string(error.message).find("object") != std::string::npos);
	uint64_t result = 123;
	REQUIRE(llvmbpf_exec(vm, nullptr, 0, &result, &error) == -EINVAL);
	REQUIRE(std::string(error.message) == "VM is not linked");
	REQUIRE(result == 123);
}

TEST_CASE_METHOD(CApi, "C API resolves LDDW values for both JIT and AOT")
{
	// map_val(map_by_fd(3)) + 2, plus map_val(map_by_idx(4)).
	REQUIRE(load({ { EBPF_OP_LDDW, 0, 2, 0, 3 },
		       { 0, 0, 0, 0, 2 },
		       { EBPF_OP_LDDW, 1, 6, 0, 4 },
		       {},
		       { EBPF_OP_ADD64_REG, 0, 1 },
		       { EBPF_OP_EXIT } }) == 0);
	llvmbpf_lddw_handlers handlers{};
	handlers.map_by_fd = [](uint32_t fd) -> uint64_t { return fd + 10; };
	handlers.map_by_idx = [](uint32_t idx) -> uint64_t { return idx + 20; };
	handlers.map_val = [](uint64_t handle) { return handle * 3; };
	SECTION("JIT")
	{
		REQUIRE(llvmbpf_compile(vm, &error) == -EIO);
		REQUIRE(std::string(error.message).find("map_val") !=
			std::string::npos);
		REQUIRE(llvmbpf_set_lddw_handlers(vm, handlers, &error) == 0);
		REQUIRE(llvmbpf_compile(vm, &error) == 0);
	}
	SECTION("AOT")
	{
		const uint8_t *data = nullptr;
		size_t size = 0;
		REQUIRE(llvmbpf_compile_aot(vm, &data, &size, &error) == -EIO);
		REQUIRE(std::string(error.message).find("map_val") !=
			std::string::npos);
		REQUIRE(llvmbpf_set_lddw_handlers(vm, handlers, &error) == 0);
		REQUIRE(llvmbpf_compile_aot(vm, &data, &size, &error) == 0);
		REQUIRE(llvmbpf_load_aot_object(vm, data, size, &error) == 0);
	}
	uint64_t result = 0;
	REQUIRE(llvmbpf_exec(vm, nullptr, 0, &result, &error) == 0);
	REQUIRE(result == (3 + 10) * 3 + 2 + (4 + 20) * 3);
}

TEST_CASE_METHOD(
	CApi,
	"C loader resolves variable and code addresses with distinct handlers")
{
	REQUIRE(load({ { EBPF_OP_LDDW, 0, 3, 0, 7 },
		       {},
		       { EBPF_OP_LDDW, 1, 4, 0, 1 },
		       {},
		       { EBPF_OP_ADD64_REG, 0, 1 },
		       { EBPF_OP_EXIT } }) == 0);
	REQUIRE(llvmbpf_compile(vm, &error) == -EIO);
	REQUIRE(std::string(error.message).find("var_addr") !=
		std::string::npos);

	llvmbpf_lddw_handlers handlers{};
	handlers.var_addr = [](uint32_t id) -> uint64_t { return id * 10; };
	REQUIRE(llvmbpf_set_lddw_handlers(vm, handlers, &error) == 0);
	REQUIRE(llvmbpf_compile(vm, &error) == -EIO);
	REQUIRE(std::string(error.message).find("code_addr") !=
		std::string::npos);
	handlers.code_addr = [](uint32_t offset) -> uint64_t {
		return offset + 100;
	};
	REQUIRE(llvmbpf_set_lddw_handlers(vm, handlers, &error) == 0);
	REQUIRE(llvmbpf_compile(vm, &error) == 0);
	uint64_t result = 0;
	REQUIRE(llvmbpf_exec(vm, nullptr, 0, &result, &error) == 0);
	REQUIRE(result == 171);
}

#ifdef LLVMBPF_TEST_WRAP_NEW
// Fail only allocations on the calling thread during one API call. Keep
// assertion machinery and the rest of the suite outside the failure scope.
static thread_local unsigned failures_left;

extern "C" void *__real__Znwm(size_t size);
extern "C" void *__wrap__Znwm(size_t size)
{
	if (failures_left) {
		--failures_left;
		throw std::bad_alloc();
	}
	return __real__Znwm(size);
}

template <typename F> static auto fail_allocations(unsigned count, F call)
{
	struct Reset {
		~Reset()
		{
			failures_left = 0;
		}
	} reset;
	failures_left = count;
	return call();
}

TEST_CASE("C boundary reports allocation failure without publishing a VM")
{
	llvmbpf_handle *out = nullptr;
	llvmbpf_error error{};
	errno = EDOM;
	int status = fail_allocations(1, [&] {
		return llvmbpf_create(&out, &error);
	});
	int saved = errno;
	REQUIRE(status == -ENOMEM);
	REQUIRE(saved == EDOM);
	REQUIRE(out == nullptr);
	REQUIRE(error.message[0] != '\0');
}

TEST_CASE_METHOD(
	CApi,
	"C loader supplies a fallback when the VM cannot save a diagnostic")
{
	const ebpf_inst code{ EBPF_OP_EXIT };
	auto load_code = [&] {
		return llvmbpf_load_code(
			vm, reinterpret_cast<const uint8_t *>(&code),
			sizeof(code), &error);
	};
	int status = fail_allocations(2, load_code);
	REQUIRE(status == -ENOMEM);
	REQUIRE(std::string(error.message) == "VM operation failed");
	REQUIRE(load_code() == 0);
	REQUIRE(error.message[0] == '\0');
}

TEST_CASE("VM handles allocation failures in operations and diagnostics")
{
	bpftime::llvmbpf_vm vm;
	const ebpf_inst code[] = { { EBPF_OP_MOV64_IMM }, { EBPF_OP_EXIT } };
	auto load = [&] { return vm.load_code(code, sizeof(code)); };

	// Both the instruction vector and its diagnostic fail to allocate.
	int status = fail_allocations(2, load);
	REQUIRE(status == -ENOMEM);
	REQUIRE(vm.get_error_message().empty());

	status = fail_allocations(1, load);
	REQUIRE(status == -ENOMEM);
	REQUIRE(vm.get_error_message() == "Unable to allocate instructions");
	auto message =
		fail_allocations(1, [&] { return vm.get_error_message(); });
	REQUIRE(message.empty());
	REQUIRE(vm.get_error_message() == "Unable to allocate instructions");
	REQUIRE(load() == 0);

	// Force a heap copy of the helper name and verify the slot stays free.
	const std::string name(128, 'h');
	auto register_helper = [&] {
		return vm.register_external_function(7, name, nullptr);
	};
	status = fail_allocations(1, register_helper);
	REQUIRE(status == -ENOMEM);
	REQUIRE(vm.get_error_message() == "Unable to register helper");
	REQUIRE(register_helper() == 0);
}
#endif
