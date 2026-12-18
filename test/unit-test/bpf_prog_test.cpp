#include <atomic>
#include <catch2/catch_test_macros.hpp>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <iostream>
#include <string>
#include <thread>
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

// r0 = expected; r2 = desired; CMPXCHG{W,DW} [r1+0], r2; exit.
// r1 carries the mem pointer passed to the JITed entry function.
static std::vector<ebpf_inst>
build_cmpxchg_prog(bool wide, uint32_t expected, uint32_t desired)
{
	uint8_t atomic_op = wide ? EBPF_ATOMIC_OPCODE_64 :
				   EBPF_ATOMIC_OPCODE_32;
	return {
		{ EBPF_OP_MOV64_IMM, 0, 0, 0, (int32_t)expected },
		{ EBPF_OP_MOV64_IMM, 2, 0, 0, (int32_t)desired },
		{ atomic_op, 1, 2, 0, EBPF_ATOMIC_OP_CMPXCHG },
		{ 0x95, 0, 0, 0, 0 },
	};
}

TEST_CASE("Test CMPXCHG 64-bit returns the atomic old value in r0")
{
	bpftime::llvmbpf_vm vm;
	auto prog = build_cmpxchg_prog(true, 0, 1);
	REQUIRE(vm.load_code(prog.data(), prog.size() * sizeof(ebpf_inst)) ==
		0);
	uint64_t cell = 0;
	uint64_t ret = 0;

	REQUIRE(vm.exec(&cell, sizeof(cell), ret) == 0);
	REQUIRE(ret == 0); // old value observed before the exchange
	REQUIRE(cell == 1); // exchange happened

	REQUIRE(vm.exec(&cell, sizeof(cell), ret) == 0);
	REQUIRE(ret == 1); // failing exchange still reports the old value
	REQUIRE(cell == 1);
}

TEST_CASE("Test CMPXCHG 32-bit zero-extends the old value into r0")
{
	bpftime::llvmbpf_vm vm;
	auto prog = build_cmpxchg_prog(false, 0, 1);
	REQUIRE(vm.load_code(prog.data(), prog.size() * sizeof(ebpf_inst)) ==
		0);
	uint32_t cell = 0;
	uint64_t ret = UINT64_MAX;

	REQUIRE(vm.exec(&cell, sizeof(cell), ret) == 0);
	REQUIRE(ret == 0); // 32-bit old value zero-extended to 64 bits
	REQUIRE(cell == 1);

	ret = UINT64_MAX;
	REQUIRE(vm.exec(&cell, sizeof(cell), ret) == 0);
	REQUIRE(ret == 1);
	REQUIRE(cell == 1);
}

// Two roles toggle one shared cell: role A runs CMPXCHG(0 -> 1), role B
// runs CMPXCHG(1 -> 0). Genuine exchanges strictly alternate, so for a
// correct implementation the success counts derived from the r0 old values
// differ by at most one. A non-atomic pre-read of the old value lets
// concurrent writers slip between the pre-read and the atomic operation,
// which breaks the bound.
TEST_CASE("Test concurrent CMPXCHG reports true atomic old values")
{
	bpftime::llvmbpf_vm vm_a;
	bpftime::llvmbpf_vm vm_b;
	auto prog_a = build_cmpxchg_prog(true, 0, 1);
	auto prog_b = build_cmpxchg_prog(true, 1, 0);
	REQUIRE(vm_a.load_code(prog_a.data(),
			       prog_a.size() * sizeof(ebpf_inst)) == 0);
	REQUIRE(vm_b.load_code(prog_b.data(),
			       prog_b.size() * sizeof(ebpf_inst)) == 0);
	auto fn_a = vm_a.compile();
	auto fn_b = vm_b.compile();
	REQUIRE(fn_a.has_value());
	REQUIRE(fn_b.has_value());

	alignas(64) std::atomic<uint64_t> cell{ 0 };
	std::atomic<uint64_t> success_a{ 0 };
	std::atomic<uint64_t> success_b{ 0 };
	constexpr int threads_per_role = 4;
	constexpr int iters_per_thread = 500'000;

	auto worker = [&](bpftime::precompiled_ebpf_function fn,
			  uint64_t expected,
			  std::atomic<uint64_t> *success) {
		for (int i = 0; i < iters_per_thread; ++i) {
			uint64_t old = fn((void *)&cell, sizeof(uint64_t));
			if (old == expected)
				success->fetch_add(1,
						   std::memory_order_relaxed);
		}
	};

	std::vector<std::thread> pool;
	for (int i = 0; i < threads_per_role; ++i) {
		pool.emplace_back(worker, *fn_a, 0, &success_a);
		pool.emplace_back(worker, *fn_b, 1, &success_b);
	}
	for (auto &t : pool)
		t.join();

	uint64_t a = success_a.load();
	uint64_t b = success_b.load();
	REQUIRE(std::llabs((long long)a - (long long)b) <= 1);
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
