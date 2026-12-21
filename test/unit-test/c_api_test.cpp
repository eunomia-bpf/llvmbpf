#include "llvmbpf_c.h"
#include "ebpf_inst.h"
#include <catch2/catch_test_macros.hpp>
#include <cerrno>
#include <stdexcept>

TEST_CASE("C boundary preserves errno and reports relocation failures")
{
	llvmbpf_handle *vm = nullptr;
	llvmbpf_error error{};
	REQUIRE(llvmbpf_create(&vm, &error) == 0);
	const ebpf_inst code[] = {
		{ EBPF_OP_LDDW, 0, 1, 0, 7 },
		{},
		{ EBPF_OP_EXIT },
	};
	REQUIRE(llvmbpf_load_code(vm, reinterpret_cast<const uint8_t *>(code),
				  sizeof(code), &error) == 0);
	llvmbpf_lddw_handlers handlers{};
	SECTION("standard exception")
	{
		handlers.map_by_fd = [](uint32_t) -> uint64_t {
			errno = ENOENT;
			throw std::runtime_error("map unavailable");
		};
	}
	SECTION("nonstandard exception")
	{
		handlers.map_by_fd = [](uint32_t) -> uint64_t {
			errno = EIO;
			throw 42;
		};
	}
	REQUIRE(llvmbpf_set_lddw_handlers(vm, handlers, &error) == 0);
	const uint8_t *data = nullptr;
	size_t size = 0;
	errno = EDOM;
	int status = llvmbpf_compile_aot(vm, &data, &size, &error);
	int saved = errno;
	REQUIRE(saved == EDOM);
	REQUIRE(status < 0);
	REQUIRE(error.message[0] != '\0');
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
	REQUIRE(llvmbpf_destroy(vm, &error) == 0);
}

static_assert(noexcept(llvmbpf_exec(nullptr, nullptr, 0, nullptr, nullptr)));

TEST_CASE("C execution requires a linked entry and leaves errno to helpers")
{
	llvmbpf_handle *vm = nullptr;
	llvmbpf_error error{};
	uint64_t result = 0;
	REQUIRE(llvmbpf_create(&vm, &error) == 0);
	auto helper = [](uint64_t, uint64_t len, uint64_t, uint64_t,
			 uint64_t) -> uint64_t {
		if (len)
			errno = EAGAIN;
		return 42;
	};
	REQUIRE(llvmbpf_register_helper(vm, 7, "helper", helper, &error) == 0);
	const ebpf_inst code[] = {
		{ EBPF_OP_MOV64_IMM, 3 },
		{ EBPF_OP_MOV64_IMM, 4 },
		{ EBPF_OP_MOV64_IMM, 5 },
		{ EBPF_OP_CALL, 0, 0, 0, 7 },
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
		REQUIRE(llvmbpf_exec(vm, nullptr, 0, &result, nullptr) == -EINVAL);
		REQUIRE(llvmbpf_load_aot_object(vm, data, size, &error) == 0);
	}

	REQUIRE(llvmbpf_exec(nullptr, nullptr, 0, &result, nullptr) == -EINVAL);
	REQUIRE(llvmbpf_exec(vm, nullptr, 0, nullptr, nullptr) == -EINVAL);
	REQUIRE(llvmbpf_exec(vm, nullptr, 1, &result, &error) == -EINVAL);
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
	REQUIRE(llvmbpf_destroy(vm, &error) == 0);
}
