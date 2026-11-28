#include <atomic>
#include <catch2/catch_test_macros.hpp>
#include <cstdint>
#include <cstdio>
#include <iostream>
#include <string>
#include <unistd.h>
#include <vector>
#include "llvmbpf.hpp"
#include "ebpf_inst.h"
#include "bpf_progs.h"

extern "C" uint64_t add_func(uint64_t a, uint64_t b, uint64_t, uint64_t,
			     uint64_t)
{
	return a + b;
}

TEST_CASE("Test aot compilation for extenal function")
{
	bpftime::llvmbpf_vm vm;
	REQUIRE(vm.register_external_function(3, "add", (void *)add_func) == 0);
	REQUIRE(vm.load_code((const void *)bpf_function_call_add,
			     sizeof(bpf_function_call_add) - 1) == 0);
	uint64_t ret = 0;
	uint64_t mem = 0;

	REQUIRE(vm.exec(&mem, sizeof(mem), ret) == 0);
	REQUIRE(ret == 4);
}

TEST_CASE("Test atomic add operation 64-bit")
{
	bpftime::llvmbpf_vm vm;
	REQUIRE(vm.load_code((const void *)bpf_atomic_add_64,
			     sizeof(bpf_atomic_add_64) - 1) == 0);
	uint64_t ret = 0;
	uint64_t mem = 0;

	REQUIRE(vm.exec(&mem, sizeof(mem), ret) == 0);
	REQUIRE(ret == 1);  // counter should be 1 after atomic add
}

TEST_CASE("Test atomic add with fetch 32-bit")
{
	bpftime::llvmbpf_vm vm;
	REQUIRE(vm.load_code((const void *)bpf_atomic_add_fetch_32,
			     sizeof(bpf_atomic_add_fetch_32) - 1) == 0);
	uint64_t ret = 0;
	uint64_t mem = 0;

	REQUIRE(vm.exec(&mem, sizeof(mem), ret) == 0);
	REQUIRE(ret == 0);  // should return old value (0) before add
}

// mov64 r2, value ; atomic-op{W,DW} [r1+0], r2 ; exit.
// r1 carries the mem pointer passed to the JITed entry function.
static std::vector<ebpf_inst>
build_atomic_rmw_prog(bool wide, uint32_t atomic_imm, uint32_t value)
{
	uint8_t atomic_op = wide ? EBPF_ATOMIC_OPCODE_64 :
				   EBPF_ATOMIC_OPCODE_32;
	return {
		{ EBPF_OP_MOV64_IMM, 2, 0, 0, (int32_t)value },
		{ atomic_op, 1, 2, 0, (int32_t)atomic_imm },
		{ 0x95, 0, 0, 0, 0 },
	};
}

TEST_CASE("Test XCHG returns the old value and replaces memory")
{
	{
		bpftime::llvmbpf_vm vm;
		auto prog =
			build_atomic_rmw_prog(true, EBPF_ATOMIC_OP_XCHG, 77);
		REQUIRE(vm.load_code(prog.data(),
				     prog.size() * sizeof(ebpf_inst)) == 0);
		alignas(8) uint64_t cell = 55;
		uint64_t ret = 0;
		REQUIRE(vm.exec(&cell, sizeof(cell), ret) == 0);
		REQUIRE(ret == 55); // old value reported through r2
		REQUIRE(cell == 77); // memory holds the new value
	}
	{
		bpftime::llvmbpf_vm vm;
		auto prog =
			build_atomic_rmw_prog(false, EBPF_ATOMIC_OP_XCHG, 1);
		REQUIRE(vm.load_code(prog.data(),
				     prog.size() * sizeof(ebpf_inst)) == 0);
		alignas(8) uint32_t cell = 0;
		uint64_t ret = UINT64_MAX;
		REQUIRE(vm.exec(&cell, sizeof(cell), ret) == 0);
		REQUIRE(ret == 0); // 32-bit old value zero-extended
		REQUIRE(cell == 1);
	}
}

TEST_CASE("Test non-fetch atomic ADD stays monotonic in generated IR")
{
	bpftime::llvmbpf_vm vm;
	auto prog = build_atomic_rmw_prog(true, EBPF_ATOMIC_ADD, 1);
	REQUIRE(vm.load_code(prog.data(),
			     prog.size() * sizeof(ebpf_inst)) == 0);

	int saved = dup(STDOUT_FILENO);
	REQUIRE(saved >= 0);
	char path[] = "/tmp/llvmbpf_rmw_ir_XXXXXX";
	int fd = mkstemp(path);
	REQUIRE(fd >= 0);
	close(fd);
	FILE *capture = freopen(path, "w", stdout);
	REQUIRE(capture != nullptr);
	auto obj = vm.do_aot_compile(true);
	std::fflush(stdout);
	dup2(saved, STDOUT_FILENO);
	close(saved);
	REQUIRE(obj.has_value());

	std::FILE *f = std::fopen(path, "r");
	REQUIRE(f != nullptr);
	std::string ir;
	char buf[512];
	while (std::fgets(buf, sizeof(buf), f) != nullptr)
		ir += buf;
	std::fclose(f);
	unlink(path);

	REQUIRE(ir.find("atomicrmw add") != std::string::npos);
	REQUIRE(ir.find("monotonic") != std::string::npos);
	REQUIRE(ir.find("seq_cst") == std::string::npos);
}

TEST_CASE("Test fetch ADD and XCHG are sequentially consistent in generated IR")
{
	for (uint32_t imm : { (uint32_t)(EBPF_ATOMIC_ADD |
					 EBPF_ATOMIC_OP_FETCH),
			     (uint32_t)EBPF_ATOMIC_OP_XCHG }) {
		bpftime::llvmbpf_vm vm;
		auto prog = build_atomic_rmw_prog(true, imm, 1);
		REQUIRE(vm.load_code(prog.data(),
				     prog.size() * sizeof(ebpf_inst)) == 0);

		int saved = dup(STDOUT_FILENO);
		REQUIRE(saved >= 0);
		char path[] = "/tmp/llvmbpf_rmw_ir_XXXXXX";
		int fd = mkstemp(path);
		REQUIRE(fd >= 0);
		close(fd);
		FILE *capture = freopen(path, "w", stdout);
		REQUIRE(capture != nullptr);
		auto obj = vm.do_aot_compile(true);
		std::fflush(stdout);
		dup2(saved, STDOUT_FILENO);
		close(saved);
		REQUIRE(obj.has_value());

		std::FILE *f = std::fopen(path, "r");
		REQUIRE(f != nullptr);
		std::string ir;
		char buf[512];
		while (std::fgets(buf, sizeof(buf), f) != nullptr)
			ir += buf;
		std::fclose(f);
		unlink(path);

		REQUIRE(ir.find("seq_cst") != std::string::npos);
	}
}
