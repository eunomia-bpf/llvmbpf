#include "llvmbpf_compiler.h"
#include "llvmbpf_runtime.h"
#include <assert.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <time.h>

static volatile sig_atomic_t child_exited;

static void on_child_exit(int signo)
{
    child_exited = signo;
}

static uint64_t add(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e)
{
    errno = EINVAL;
    return a + b + c + d + e;
}

static void stack_bounds(void)
{
    const struct { uint8_t op, regs; int16_t off; int valid; } cases[] = {
        {0x7a, 0x0a, -520, 0}, {0x61, 0xa0, -2, 0}, {0xdb, 0x0a, 0, 0},
        {0x7a, 0x0a, -512, 1}, {0x72, 0x0a, -1, 1},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        uint16_t off = (uint16_t)cases[i].off;
        const uint8_t code[] = {cases[i].op, cases[i].regs, off & 255, off >> 8,
                               42, 0, 0, 0, 0x95, 0, 0, 0, 0, 0, 0, 0};
        /* Loads and atomics require a zero immediate. */
        uint8_t program[sizeof(code)];
        for (size_t j = 0; j < sizeof(code); ++j) program[j] = code[j];
        if (cases[i].op == 0x61 || cases[i].op == 0xdb) program[4] = 0;
        llvmbpf_buffer b = {0};
        llvmbpf_options opts = {0};
        int rc = llvmbpf_emit_llvm_ir(program, sizeof(program), &b);
        assert((rc == 0) == cases[i].valid);
        if (!rc) llvmbpf_compiler_free(b);
        for (uint16_t arch = 1; arch <= 2; ++arch) {
            rc = llvmbpf_emit_with_options(program, sizeof(program), arch, &opts, &b);
            assert((rc == 0) == cases[i].valid);
            if (!rc) llvmbpf_compiler_free(b);
            rc = llvmbpf_compile_aot(program, sizeof(program), arch, &b);
            assert((rc == 0) == cases[i].valid);
            if (!rc) llvmbpf_compiler_free(b);
        }
    }
}

int main(void)
{
    stack_bounds();
    const uint8_t program[] = {
        0x18, 0x11, 0, 0, 7, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0,
        0x85, 0, 0, 0, 1, 0, 0, 0,
        0x95, 0, 0, 0, 0, 0, 0, 0,
    };
    llvmbpf_buffer b;
    llvmbpf_image image = {0};
    assert(!llvmbpf_rt_exec(NULL, NULL, 0, NULL));
    assert(!llvmbpf_rt_exec(&image, NULL, 0, NULL));
    assert(llvmbpf_emit_llvm_ir(program, 8, &b) != 0);
    assert(!llvmbpf_emit_llvm_ir(program, sizeof(program), &b));
    assert(b.len > 0);
    llvmbpf_compiler_free(b);
    llvmbpf_options opts = {0};
#if defined(__aarch64__)
    const uint16_t host_arch = 2;
#elif defined(__x86_64__)
    const uint16_t host_arch = 1;
#else
#error "unsupported host architecture"
#endif
    void (*previous)(int) = signal(SIGCHLD, on_child_exit);
    assert(previous != SIG_ERR);
    assert(!llvmbpf_emit_with_options(program, sizeof(program), host_arch, &opts, &b));
    llvmbpf_compiler_free(b);
    assert(!child_exited);
    assert(signal(SIGCHLD, previous) != SIG_ERR);
    assert(!llvmbpf_compile_aot(program, sizeof(program), host_arch, &b));
    assert(b.data[16] == 2 && b.data[20] == 1);
    assert(llvmbpf_rt_load(b.data, b.len - 1, b.len, &image) != 0);
    assert(!llvmbpf_rt_load(b.data, b.len, b.len, &image));
    llvmbpf_compiler_free(b);
    uint64_t value = 40;
    llvmbpf_helper_fn helpers[] = {NULL, NULL};
    llvmbpf_rt_env env = {helpers, 2, 1, &value};
    assert(!llvmbpf_rt_exec(&image, NULL, 0, NULL));
    assert(!llvmbpf_rt_exec(&image, NULL, 0, &env));
    helpers[1] = add;
    env.helper_count = 1;
    assert(!llvmbpf_rt_exec(&image, NULL, 0, &env));
    env.helper_count = 2;
    env.lddw_count = 0;
    assert(!llvmbpf_rt_exec(&image, NULL, 0, &env));
    env.lddw_count = 1;
    unsigned char memory[2] = {0};
    errno = EDOM;
    assert(llvmbpf_rt_exec(&image, memory, sizeof(memory), &env) == 42);
    assert(errno == EINVAL);
    clock_t start = clock();
    for (int i = 0; i < 1000000; ++i)
        assert(llvmbpf_rt_exec(&image, memory, sizeof(memory), &env) == 42);
    double ns = 1e3 * (clock() - start) / CLOCKS_PER_SEC;
    printf("%.2f ns/exec (process CPU time)\n", ns);
    llvmbpf_rt_unload(&image);
    assert(!llvmbpf_rt_exec(&image, NULL, 0, NULL));
}
