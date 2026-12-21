#ifndef LLVMBPF_RUNTIME_H
#define LLVMBPF_RUNTIME_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

typedef uint64_t (*llvmbpf_helper_fn)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
typedef struct llvmbpf_rt_env {
    const llvmbpf_helper_fn *helpers;
    uint32_t helper_count;
    uint32_t lddw_count;
    const uint64_t *lddw_values;
} llvmbpf_rt_env;

typedef struct llvmbpf_image {
    uintptr_t opaque[4];
} llvmbpf_image;

/* Use fresh storage. Only a zero return initializes the image. */
int llvmbpf_rt_load(const uint8_t *bytes, size_t len, size_t max_code_size,
                    llvmbpf_image *out);
/* Explicit compatibility path for authenticated LLVM images. Skips decoding. */
int llvmbpf_rt_load_trusted_aot(const uint8_t *bytes, size_t len, size_t max_code_size,
                               llvmbpf_image *out);
/* Trusted native code only. Caller guarantees all accesses and calls are valid.
 * Null, zero-initialized and unloaded handles return zero. A non-null
 * handle must still point to initialized storage.
 * Execution leaves any changes to errno made by helpers visible to the caller. */
uint64_t llvmbpf_rt_exec(const llvmbpf_image *image, void *mem, size_t mem_len,
                         const llvmbpf_rt_env *env);
/* Do not copy the handle. Unload once after the final execution returns. */
void llvmbpf_rt_unload(llvmbpf_image *image);

#ifdef __cplusplus
}
#endif
#endif
