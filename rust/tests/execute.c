#include "llvmbpf_runtime.h"
#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static uint64_t sum(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e)
{
    return a + b + c + d + e;
}

int main(int argc, char **argv)
{
    static uint8_t code[1 << 20];
    size_t n = fread(code, 1, sizeof(code), stdin);
    assert(n && feof(stdin));
    llvmbpf_image image = {0};
    assert(!llvmbpf_rt_exec(NULL, NULL, 0, NULL));
    assert(!llvmbpf_rt_exec(&image, NULL, 0, NULL));
    if (argc == 2 && !strcmp(argv[1], "reject")) {
        assert(llvmbpf_rt_load(code, n, sizeof(code), &image) != 0);
        return 0;
    }
    if (argc == 2 && !strcmp(argv[1], "llvm"))
        assert(!llvmbpf_rt_load_trusted_aot(code, n, sizeof(code), &image));
    else
        assert(!llvmbpf_rt_load(code, n, sizeof(code), &image));
    uint64_t data = UINT64_C(0x80ff00aa8000ff81), slot = 40;
    llvmbpf_helper_fn helpers[] = {NULL, sum};
    llvmbpf_rt_env env = {helpers, 2, 1, &slot};
    printf("%" PRIu64 "\n", llvmbpf_rt_exec(&image, &data, sizeof(data), &env));
    llvmbpf_rt_unload(&image);
    assert(!llvmbpf_rt_exec(&image, NULL, 0, NULL));
}
