#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers.hpp>
#include <cerrno>
#include <cstdint>
#include <iostream>
#include <vector>
#include "llvmbpf.hpp"
#include "ebpf_inst.h"

/*

int test()
{
	int a = 1;
	int b = 2;
	if (a + b > 2) {
		return 4;
	} else {
		return 5;
	}
}

0 mov r1, 0x1
1 stxw [r10-8], r1
2 mov r1, 0x2
3 stxw [r10-12], r1
4 ldxw r1, [r10-8]
5 ldxw r2, [r10-12]
6 add r1, r2
7 lsh r1, 0x20
8 arsh r1, 0x20
9 mov r2, 0x3
10 jsgt r2, r1, +4

11 ja +0

12 mov r1, 0x4
13 stxw [r10-4], r1
14 ja +3

15 mov r1, 0x5
16 stxw [r10-4], r1
17 ja +0

18 ldxw r0, [r10-4]
19 exit
20
*/

const unsigned char simple_cond_1[] =
	"\xb7\x01\x00\x00\x01\x00\x00\x00\x63\x1a\xf8\xff\x00\x00\x00\x00\xb7\x01\x00\x00\x02\x00\x00\x00\x63"
	"\x1a\xf4\xff\x00\x00\x00\x00\x61\xa1\xf8\xff\x00\x00\x00\x00\x61\xa2\xf4\xff\x00\x00\x00\x00\x0f\x21"
	"\x00\x00\x00\x00\x00\x00\x67\x01\x00\x00\x20\x00\x00\x00\xc7\x01\x00\x00\x20\x00\x00\x00\xb7\x02\x00"
	"\x00\x03\x00\x00\x00\x6d\x12\x04\x00\x00\x00\x00\x00\x05\x00\x00\x00\x00\x00\x00\x00\xb7\x01\x00\x00"
	"\x04\x00\x00\x00\x63\x1a\xfc\xff\x00\x00\x00\x00\x05\x00\x03\x00\x00\x00\x00\x00\xb7\x01\x00\x00\x05"
	"\x00\x00\x00\x63\x1a\xfc\xff\x00\x00\x00\x00\x05\x00\x00\x00\x00\x00\x00\x00\x61\xa0\xfc\xff\x00\x00"
	"\x00\x00\x95\x00\x00\x00\x00\x00\x00\x00";

// Example test case for simple condition
TEST_CASE("Test simple cond")
{
	bpftime::llvmbpf_vm vm;

	SECTION("Execute without loading code")
	{
		vm.unload_code();
		uint64_t ret = 0;
		uint64_t mem = 0;

		REQUIRE(vm.exec(&mem, sizeof(mem), ret) != 0);
		REQUIRE(vm.get_error_message() == "No instructions provided");
	}

	REQUIRE(vm.load_code((const void *)simple_cond_1,
			     sizeof(simple_cond_1) - 1) == 0);

	SECTION("Load valid code and execute")
	{
		uint64_t ret = 0;
		uint64_t mem = 0;

		REQUIRE(vm.compile());
		// compile double times
		REQUIRE(vm.compile());

		REQUIRE(vm.exec(&mem, sizeof(mem), ret) == 0);
		REQUIRE(ret == 4);
	}

	SECTION("Load code with invalid length")
	{
		REQUIRE(vm.load_code((const void *)simple_cond_1,
				     sizeof(simple_cond_1) - 2) != 0);
		REQUIRE(vm.get_error_message() ==
			"Code len must be a multiple of 8");
	}

	SECTION("Execute unloading code")
	{
		vm.unload_code();
		uint64_t ret = 0;
		uint64_t mem = 0;

		REQUIRE(vm.exec(&mem, sizeof(mem), ret) != 0);
		REQUIRE(vm.get_error_message() == "No instructions provided");
	}
}

TEST_CASE("Test external function registration")
{
	bpftime::llvmbpf_vm vm;

	SECTION("Register valid external function")
	{
		void *dummy_function = (void *)0xdeadbeef;
		REQUIRE(vm.register_external_function(0, "test_func",
						      dummy_function) == 0);
	}

	SECTION("Register external function with out of bounds index")
	{
		void *dummy_function = (void *)0xdeadbeef;
		REQUIRE(vm.register_external_function(MAX_EXT_FUNCS + 1,
						      "test_func",
						      dummy_function) != 0);
		REQUIRE(vm.get_error_message() == "Index too large");
	}

	SECTION("Register external function with existing index")
	{
		void *dummy_function = (void *)0xdeadbeef;
		REQUIRE(vm.register_external_function(0, "test_func",
						      dummy_function) == 0);
		REQUIRE(vm.register_external_function(0, "test_func",
						      dummy_function) != 0);
		REQUIRE(vm.get_error_message() == "Already defined");
	}
}

TEST_CASE("Test AOT compilation and loading")
{
	bpftime::llvmbpf_vm vm;
	REQUIRE(vm.load_code((const void *)simple_cond_1,
			     sizeof(simple_cond_1) - 1) == 0);

	SECTION("load invalid AOT object")
	{
		std::vector<uint8_t> invalid_object{ 0x00, 0x01, 0x02, 0x03 };
		auto func = vm.load_aot_object(invalid_object);
		REQUIRE(!func.has_value());
		REQUIRE(vm.get_error_message() ==
			"The file was not recognized as a valid object file");
	}

	SECTION("AOT compile and load")
	{
		auto object_code_opt = vm.do_aot_compile(true);
		REQUIRE(object_code_opt.has_value()); // Ensure that the
						      // optional contains a
						      // value
		auto &object_code = object_code_opt.value(); // Extract the
							     // vector from the
							     // optional
		REQUIRE(!object_code.empty());

		auto func = vm.load_aot_object(object_code);
		REQUIRE(func.has_value());

		// A loader without source instructions cannot re-emit the object for sizing.
		bpftime::llvmbpf_vm loader;
		REQUIRE(loader.load_aot_object(object_code));
		REQUIRE_FALSE(loader.get_compiled_code());
		REQUIRE(loader.get_error_message() == "No instructions provided");
	}

	SECTION("Load AOT object after JIT compilation")
	{
		auto object_code_opt = vm.do_aot_compile(false);
		REQUIRE(object_code_opt.has_value());
		auto &object_code = object_code_opt.value();
		REQUIRE(!object_code.empty());

		auto func = vm.load_aot_object(object_code);
		REQUIRE(func.has_value());

		// Attempt to load another object after JIT compilation
		auto another_object_code_opt = vm.do_aot_compile(true);
		REQUIRE(another_object_code_opt.has_value());
		auto &another_object_code = another_object_code_opt.value();
		REQUIRE(!another_object_code.empty());

		auto func2 = vm.load_aot_object(another_object_code);
		REQUIRE(!func2.has_value());
		REQUIRE(vm.get_error_message() == "Already compiled");
	}
}

TEST_CASE("Test loading and executing incorrect code")
{
	bpftime::llvmbpf_vm vm;

	// Example of incorrect or malformed eBPF instructions
	const unsigned char wrong_code[] =
		"\x00\x00\x00\x00\x00\x00\x00\x00"; // Invalid eBPF instruction

	SECTION("Execute without valid code")
	{
		vm.unload_code(); // Ensure no code is loaded
		uint64_t ret = 0;
		uint64_t mem = 0;

		REQUIRE(vm.exec(&mem, sizeof(mem), ret) != 0);
		REQUIRE(vm.get_error_message() ==
			"No instructions provided"); // Assuming this is the
						     // error message
	}

	SECTION("Load and execute incorrect code")
	{
		REQUIRE(vm.load_code((const void *)wrong_code,
				     sizeof(wrong_code) - 1) == 0);

		uint64_t ret = 0;
		uint64_t mem = 0;

		REQUIRE(vm.exec(&mem, sizeof(mem), ret) != 0); // Execution
							       // should fail
		REQUIRE(vm.get_error_message() ==
			"Unsupported or illegal opcode: 0 at pc 0"); // Assuming
								     // this
								     // error
								     // message
	}
}

TEST_CASE("Test sign-extending LDX loads")
{
	uint64_t mem = 0;

	SECTION("ldxsb sign extends byte loads")
	{
		bpftime::llvmbpf_vm vm;
		const unsigned char program[] = {
			0x72, 0x0a, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00,
			0x91, 0xa0, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
			0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		};
		uint64_t ret = 0;
		REQUIRE(vm.load_code(program, sizeof(program)) == 0);
		REQUIRE(vm.exec(&mem, sizeof(mem), ret) == 0);
		REQUIRE(ret == 0xffffffffffffff80ULL);
	}

	SECTION("ldxsh sign extends half-word loads")
	{
		bpftime::llvmbpf_vm vm;
		const unsigned char program[] = {
			0x6a, 0x0a, 0xfe, 0xff, 0x01, 0x80, 0x00, 0x00,
			0x89, 0xa0, 0xfe, 0xff, 0x00, 0x00, 0x00, 0x00,
			0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		};
		uint64_t ret = 0;
		REQUIRE(vm.load_code(program, sizeof(program)) == 0);
		REQUIRE(vm.exec(&mem, sizeof(mem), ret) == 0);
		REQUIRE(ret == 0xffffffffffff8001ULL);
	}

	SECTION("ldxsw sign extends word loads")
	{
		bpftime::llvmbpf_vm vm;
		const unsigned char program[] = {
			0x62, 0x0a, 0xfc, 0xff, 0x01, 0x00, 0x00, 0x80,
			0x81, 0xa0, 0xfc, 0xff, 0x00, 0x00, 0x00, 0x00,
			0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		};
		uint64_t ret = 0;
		REQUIRE(vm.load_code(program, sizeof(program)) == 0);
		REQUIRE(vm.exec(&mem, sizeof(mem), ret) == 0);
		REQUIRE(ret == 0xffffffff80000001ULL);
	}
}

const unsigned char xdp_counter_bytecode[] = "\x79\x16\x00\x00\x00\x00\x00\x00"
					     "\x79\x17\x08\x00\x00\x00\x00\x00"
					     "\xb7\x01\x00\x00\x00\x00\x00\x00"
					     "\x63\x1a\xfc\xff\x00\x00\x00\x00"
					     "\xbf\xa2\x00\x00\x00\x00\x00\x00"
					     "\x07\x02\x00\x00\xfc\xff\xff\xff"
					     "\x18\x11\x00\x00\x05\x00\x00\x00"
					     "\x00\x00\x00\x00\x00\x00\x00\x00"
					     "\x85\x00\x00\x00\x01\x00\x00\x00"
					     "\xbf\x01\x00\x00\x00\x00\x00\x00"
					     "\xb7\x00\x00\x00\x02\x00\x00\x00"
					     "\x15\x01\x18\x00\x00\x00\x00\x00"
					     "\x61\x11\x00\x00\x00\x00\x00\x00"
					     "\x55\x01\x16\x00\x00\x00\x00\x00"
					     "\x18\x21\x00\x00\x06\x00\x00\x00"
					     "\x00\x00\x00\x00\x00\x00\x00\x00"
					     "\x79\x12\x00\x00\x00\x00\x00\x00"
					     "\x07\x02\x00\x00\x01\x00\x00\x00"
					     "\x7b\x21\x00\x00\x00\x00\x00\x00"
					     "\xb7\x00\x00\x00\x01\x00\x00\x00"
					     "\xbf\x61\x00\x00\x00\x00\x00\x00"
					     "\x07\x01\x00\x00\x0e\x00\x00\x00"
					     "\x2d\x71\x0d\x00\x00\x00\x00\x00"
					     "\x69\x61\x00\x00\x00\x00\x00\x00"
					     "\x69\x62\x06\x00\x00\x00\x00\x00"
					     "\x6b\x26\x00\x00\x00\x00\x00\x00"
					     "\x69\x62\x08\x00\x00\x00\x00\x00"
					     "\x69\x63\x02\x00\x00\x00\x00\x00"
					     "\x6b\x36\x08\x00\x00\x00\x00\x00"
					     "\x6b\x26\x02\x00\x00\x00\x00\x00"
					     "\x69\x62\x0a\x00\x00\x00\x00\x00"
					     "\x69\x63\x04\x00\x00\x00\x00\x00"
					     "\x6b\x36\x0a\x00\x00\x00\x00\x00"
					     "\x6b\x16\x06\x00\x00\x00\x00\x00"
					     "\x6b\x26\x04\x00\x00\x00\x00\x00"
					     "\xb7\x00\x00\x00\x03\x00\x00\x00"
					     "\x95\x00\x00\x00\x00\x00\x00\x00";

TEST_CASE("Test compile with no require helper")
{
	bpftime::llvmbpf_vm vm;
	auto code = xdp_counter_bytecode;
	size_t code_len = sizeof(xdp_counter_bytecode) - 1;
	uint64_t res = 0;

	REQUIRE(vm.load_code(code, code_len) == 0);

	auto func = vm.compile();
	REQUIRE(!func.has_value()); // Compilation should fail due to missing
				    // helpers
	REQUIRE(vm.get_error_message() ==
		"Ext func not found: _bpf_helper_ext_0001");
}

uint64_t map_val(uint64_t val)
{
	return 0;
}

namespace {

uint8_t inline_bpf_mem[] = { 0x11, 0x22, 0x33, 0x44,
			     0x55, 0x66, 0x77, 0x88 };
uint32_t inline_ctl_array[2] = { 0, 0 };
uint64_t inline_cntrs_array[2] = { 0, 0 };
uint64_t inline_lookup_helper_calls = 0;

void reset_inline_map_state()
{
	inline_ctl_array[0] = 0;
	inline_ctl_array[1] = 0;
	inline_cntrs_array[0] = 0;
	inline_cntrs_array[1] = 0;
	inline_lookup_helper_calls = 0;
}

void *counted_bpf_map_lookup_elem(uint64_t map_handle, void *key)
{
	inline_lookup_helper_calls++;
	auto index = *reinterpret_cast<uint32_t *>(key);
	if (map_handle == 5 && index < 2) {
		return &inline_ctl_array[index];
	}
	if (map_handle == 6 && index < 2) {
		return &inline_cntrs_array[index];
	}
	return nullptr;
}

uint64_t inline_map_val(uint64_t map_handle)
{
	if (map_handle == 5) {
		return reinterpret_cast<uint64_t>(inline_ctl_array);
	}
	if (map_handle == 6) {
		return reinterpret_cast<uint64_t>(inline_cntrs_array);
	}
	return 0;
}

} // namespace

TEST_CASE("Test compile with no LDDW helper")
{
	bpftime::llvmbpf_vm vm;
	auto code = xdp_counter_bytecode;
	size_t code_len = sizeof(xdp_counter_bytecode) - 1;
	uint64_t res = 0;

	REQUIRE(vm.load_code(code, code_len) == 0);

	vm.register_external_function(1, "bpf_map_lookup_elem",
				      (void *)nullptr);

	// Set some helpers to nullptr, which should simulate a missing helper
	vm.set_lddw_helpers(nullptr, nullptr, nullptr, nullptr, nullptr);

	auto func = vm.compile();
	REQUIRE(!func.has_value()); // Compilation should fail due to missing
	REQUIRE(vm.get_error_message() ==
		"map_val is not provided, unable to compile at pc 14");
}


TEST_CASE("Test compile with default LDDW helper")
{
	bpftime::llvmbpf_vm vm;
	auto code = xdp_counter_bytecode;
	size_t code_len = sizeof(xdp_counter_bytecode) - 1;
	uint64_t res = 0;

	REQUIRE(vm.load_code(code, code_len) == 0);

	vm.register_external_function(1, "bpf_map_lookup_elem",
				      (void *)map_val);

	// Set some helpers to nullptr, which should simulate a missing helper
	vm.set_lddw_helpers(nullptr, nullptr, map_val, nullptr, nullptr);

	auto func = vm.compile();
	REQUIRE(func.has_value()); // Compilation should success because the
				   // default helpers are provided
}

TEST_CASE("Test helper-based array lookup fallback path")
{
	bpftime::llvmbpf_vm vm;
	uint64_t ret = 0;

	reset_inline_map_state();
	REQUIRE(vm.load_code(xdp_counter_bytecode,
			     sizeof(xdp_counter_bytecode) - 1) == 0);
	REQUIRE(vm.register_external_function(
			1, "bpf_map_lookup_elem",
			(void *)counted_bpf_map_lookup_elem) == 0);
	vm.set_lddw_helpers(nullptr, nullptr, inline_map_val, nullptr,
			    nullptr);

	REQUIRE(vm.exec(inline_bpf_mem, sizeof(inline_bpf_mem), ret) == 0);
	REQUIRE(inline_lookup_helper_calls == 1);
	REQUIRE(inline_cntrs_array[0] == 1);
}

TEST_CASE("Test helper-based array lookup can be inlined")
{
	bpftime::llvmbpf_vm vm;
	uint64_t ret = 0;

	reset_inline_map_state();
	REQUIRE(vm.load_code(xdp_counter_bytecode,
			     sizeof(xdp_counter_bytecode) - 1) == 0);
	REQUIRE(vm.register_external_function(
			1, "bpf_map_lookup_elem",
			(void *)counted_bpf_map_lookup_elem) == 0);
	REQUIRE(vm.register_array_map(bpftime::array_map_descriptor{
			.map_handle = 5,
			.value_base =
				reinterpret_cast<uint64_t>(inline_ctl_array),
			.value_size = sizeof(uint32_t),
			.value_stride = sizeof(uint32_t),
			.max_entries = 2,
		}) == 0);
	vm.set_lddw_helpers(nullptr, nullptr, inline_map_val, nullptr,
			    nullptr);

	REQUIRE(vm.exec(inline_bpf_mem, sizeof(inline_bpf_mem), ret) == 0);
	REQUIRE(inline_lookup_helper_calls == 0);
	REQUIRE(inline_cntrs_array[0] == 1);
}

TEST_CASE("Test BTF line info produces working debug metadata")
{
	bpftime::llvmbpf_vm vm;
	REQUIRE(vm.load_code((const void *)simple_cond_1,
			     sizeof(simple_cond_1) - 1) == 0);

	SECTION("Sparse line info")
	{
		// Sparse entries: pcs before the first entry and between
		// entries must still resolve, and codegen must stay valid.
		REQUIRE(vm.load_line_info({
				{ 4, "test.bpf.c", 12, 3 },
				{ 9, "test.bpf.c", 20, 5 },
				{ 18, "test.bpf.c", 31, 1 },
			}) == 0);

		uint64_t ret = 0;
		uint64_t mem = 0;
		REQUIRE(vm.compile());
		REQUIRE(vm.exec(&mem, sizeof(mem), ret) == 0);
		REQUIRE(ret == 4);
	}

	SECTION("Empty file name falls back")
	{
		REQUIRE(vm.load_line_info({
				{ 0, "", 1, 1 },
			}) == 0);

		uint64_t ret = 0;
		uint64_t mem = 0;
		REQUIRE(vm.compile());
		REQUIRE(vm.exec(&mem, sizeof(mem), ret) == 0);
		REQUIRE(ret == 4);
	}
}

TEST_CASE("Test NVPTX backend availability")
{
	// generate_ptx() only needs the NVPTX backend registered in the
	// TargetRegistry; it does not need CUDA or a GPU, and it does
	// not create an LLJIT instance.
	bpftime::llvmbpf_vm vm;
	REQUIRE(vm.load_code((const void *)simple_cond_1,
			     sizeof(simple_cond_1) - 1) == 0);
#ifdef LLVMBPF_TEST_HAS_NVPTX
	auto ptx = vm.generate_ptx("sm_60");
	REQUIRE(ptx.has_value());
	REQUIRE(ptx->find(".target sm_60") != std::string::npos);
	REQUIRE(ptx->find(".visible .func bpf_main") != std::string::npos);
#else
	REQUIRE_THROWS_WITH(vm.generate_ptx("sm_60"),
		"NVPTX backend is not available in this LLVM build");
#endif
}

// A program with more than 64K instructions used to hang codegen: the pc
// loop counter and every jump/call target map were uint16_t, so the loop
// wrapped at 65536 and never reached its bound. Keep the program
// straight-line and cheap so the case stays a unit test.
TEST_CASE("Programs longer than 65536 instructions compile and run")
{
	constexpr uint32_t n_adds = 70000;
	std::vector<ebpf_inst> insns;
	insns.reserve(n_adds + 2);
	// r0 = 0
	insns.push_back({ .opcode = 0xb7, .dst = 0, .src = 0,
			  .offset = 0, .imm = 0 });
	// n_adds * r0 += 1
	for (uint32_t i = 0; i < n_adds; i++)
		insns.push_back({ .opcode = 0x07, .dst = 0, .src = 0,
				  .offset = 0, .imm = 1 });
	insns.push_back({ .opcode = 0x95 });

	REQUIRE(insns.size() > 65536);
	bpftime::llvmbpf_vm vm;
	REQUIRE(vm.load_code(insns.data(),
			     insns.size() * sizeof(ebpf_inst)) == 0);
	REQUIRE(vm.load_line_info({ { 65540, "big.bpf.c", 7, 1 },
				    { 70000, "big.bpf.c", 9, 1 } }) == 0);
	REQUIRE(vm.compile());

	uint64_t mem = 0;
	uint64_t ret = 0;
	REQUIRE(vm.exec(&mem, sizeof(mem), ret) == 0);
	REQUIRE(ret == n_adds);
}

#ifdef __linux__
#include <cstring>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>
#include "ebpf_inst.h"

static bpftime::precompiled_ebpf_function small_stack_program;
static uint64_t small_stack_value = 0x123456789abcdef0ULL;
static uint64_t small_stack_result;

static void run_small_stack_program()
{
	small_stack_result = small_stack_program(&small_stack_value,
					       sizeof(small_stack_value));
}

TEST_CASE("Call-free helper program fits a guarded page", "[stack]")
{
	bpftime::llvmbpf_vm vm;
	const ebpf_inst code[] = {
		{0xbf, 6, 1, 0, 0}, {0xbf, 1, 10, 0, 0},
		{0x07, 1, 0, 0, -8}, {0xbf, 2, 6, 0, 0},
		{0xb7, 3, 0, 0, 8}, {0x85, 0, 0, 0, 1001},
		{0x79, 0, 10, -8, 0}, {0x95, 0, 0, 0, 0}
	};
	REQUIRE(vm.register_external_function(
		1001, "copy", reinterpret_cast<void *>(std::memcpy)) == 0);
	REQUIRE(vm.load_code(code, sizeof(code)) == 0);
	auto compiled = vm.compile();
	REQUIRE(compiled);
	small_stack_program = *compiled;
	REQUIRE(small_stack_program(&small_stack_value,
				   sizeof(small_stack_value)) == small_stack_value);
	const pid_t pid = fork();
	REQUIRE(pid >= 0);
	if (pid == 0) {
		const rlimit cores{0, 0};
		setrlimit(RLIMIT_CORE, &cores);
		const size_t page = sysconf(_SC_PAGESIZE);
		const size_t guard = 65536;
		void *area = mmap(nullptr, guard + 2 * page, PROT_NONE,
				 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		if (area == MAP_FAILED ||
		    mprotect(static_cast<char *>(area) + guard, page,
			     PROT_READ | PROT_WRITE))
			_exit(1);
		ucontext_t caller{}, small{};
		if (getcontext(&small))
			_exit(2);
		small.uc_stack.ss_sp = static_cast<char *>(area) + guard;
		small.uc_stack.ss_size = page;
		small.uc_link = &caller;
		makecontext(&small, run_small_stack_program, 0);
		if (swapcontext(&caller, &small))
			_exit(3);
		_exit(small_stack_result == small_stack_value ? 0 : 4);
	}
	int status = 0;
	REQUIRE(waitpid(pid, &status, 0) == pid);
	REQUIRE(WIFEXITED(status));
	REQUIRE(WEXITSTATUS(status) == 0);
}

TEST_CASE("Nested local calls preserve each BPF stack frame", "[stack]")
{
	bpftime::llvmbpf_vm vm;
	const ebpf_inst code[] = {
		{0x62, 10, 0, -8, 41}, {0x85, 0, 1, 0, 3},
		{0x61, 1, 10, -8, 0}, {0x0f, 0, 1, 0, 0},
		{0x95, 0, 0, 0, 0}, {0x62, 10, 0, -8, 42},
		{0x85, 0, 1, 0, 2}, {0x61, 0, 10, -8, 0},
		{0x95, 0, 0, 0, 0}, {0x62, 10, 0, -8, 43},
		{0x61, 0, 10, -8, 0}, {0x95, 0, 0, 0, 0}
	};
	REQUIRE(vm.load_code(code, sizeof(code)) == 0);
	uint64_t result = 0;
	REQUIRE(vm.exec(nullptr, 0, result) == 0);
	REQUIRE(result == 83);
}
#endif

TEST_CASE("VM rejects invalid sizes and can reload after repeated unload")
{
	bpftime::llvmbpf_vm vm;
	const ebpf_inst code[] = { { EBPF_OP_MOV64_IMM, 0, 0, 0, 42 },
				   { EBPF_OP_EXIT } };
	REQUIRE(vm.load_code(nullptr, sizeof(code)) == -EINVAL);
	REQUIRE(vm.load_code(code, 0) == -EINVAL);
	REQUIRE(vm.get_error_message() == "No instructions provided");
	if constexpr (SIZE_MAX / sizeof(ebpf_inst) >= UINT32_MAX) {
		REQUIRE(vm.load_code(code,
				     size_t(UINT32_MAX) * sizeof(ebpf_inst)) ==
			-E2BIG);
		REQUIRE(vm.get_error_message() == "Too many instructions");
	}

	REQUIRE(vm.load_code(code, sizeof(code)) == 0);
	vm.unload_code();
	vm.unload_code();
	uint64_t result = 123;
	REQUIRE(vm.exec(nullptr, 0, result) == -1);
	REQUIRE(result == 123);
	REQUIRE_FALSE(vm.do_aot_compile());
	REQUIRE(vm.get_error_message() == "No instructions provided");
	REQUIRE(vm.load_code(code, sizeof(code)) == 0);
	REQUIRE(vm.exec(nullptr, 0, result) == 0);
	REQUIRE(result == 42);
}

TEST_CASE("VM validates array map dimensions before reserving a handle")
{
	bpftime::llvmbpf_vm vm;
	bpftime::array_map_descriptor map{};
	map.key_size = 8;
	REQUIRE(vm.register_array_map(map) == -EINVAL);
	REQUIRE(vm.get_error_message() == "Array map key_size must be 4 bytes");
	map.key_size = 4;
	REQUIRE(vm.register_array_map(map) == -EINVAL);
	REQUIRE(vm.get_error_message() ==
		"Array map max_entries must be non-zero");
	map.max_entries = 1;
	REQUIRE(vm.register_array_map(map) == -EINVAL);
	REQUIRE(vm.get_error_message() ==
		"Array map value_size/value_stride must be non-zero");
	map.value_stride = 8;
	REQUIRE(vm.register_array_map(map) == 0);
	REQUIRE(vm.register_array_map(map) == -EEXIST);
	REQUIRE(vm.get_error_message() == "Array map already defined");
}

TEST_CASE("VM freezes configuration and exposes the compiled entry")
{
	bpftime::llvmbpf_vm vm;
	REQUIRE_FALSE(vm.get_compiled_code());
	REQUIRE(vm.get_error_message() == "Not compiled");
	REQUIRE(vm.set_optimization_level(-1) == -EINVAL);
	REQUIRE(vm.set_optimization_level(4) == -EINVAL);
	REQUIRE(vm.set_optimization_level(0) == 0);
	REQUIRE(vm.set_target_cpu("generic") == 0);
	REQUIRE(vm.set_target_features("") == 0);
	const std::vector<std::string> disabled{ "LoopUnrollPass" };
	REQUIRE(vm.set_disabled_passes(disabled) == 0);
	REQUIRE(vm.set_log_passes(false) == 0);

	const ebpf_inst code[] = { { EBPF_OP_MOV64_IMM, 0, 0, 0, 42 },
				   { EBPF_OP_EXIT } };
	REQUIRE(vm.load_code(code, sizeof(code)) == 0);
	auto entry = vm.compile();
	REQUIRE(entry);
	REQUIRE(vm.compile() == entry);
	REQUIRE(vm.get_error_message() == "Already compiled");
	REQUIRE(vm.set_optimization_level(3) == -EBUSY);
	REQUIRE(vm.set_target_cpu("other") == -EBUSY);
	REQUIRE(vm.set_target_features("+other") == -EBUSY);
	REQUIRE(vm.set_disabled_passes({}) == -1);
	REQUIRE(vm.set_log_passes(true) == -1);
	REQUIRE(vm.register_array_map({}) == -EBUSY);
	REQUIRE(vm.get_target_cpu() == "generic");
	REQUIRE(vm.get_target_features().empty());
	REQUIRE(vm.get_disabled_passes() == disabled);

	auto compiled = vm.get_compiled_code();
	REQUIRE(compiled);
	REQUIRE(compiled->data == reinterpret_cast<const uint8_t *>(*entry));
	REQUIRE(compiled->size > 0);
}
