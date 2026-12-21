#ifndef LLVMBPF_COMPILER_H
#define LLVMBPF_COMPILER_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

typedef struct llvmbpf_buffer {
    uint8_t *data;
    size_t len;
} llvmbpf_buffer;

/* Return 0 on success. Free the length-delimited result exactly once. */
int llvmbpf_emit_llvm_ir(const uint8_t *program, size_t len, llvmbpf_buffer *out);
/* arch 1 selects x86-64, 2 selects little-endian AArch64. */
int llvmbpf_compile_native(const uint8_t *program, size_t len, uint16_t arch,
                           llvmbpf_buffer *out);
/* Optional optimizing backend. Requires LLVM tools on PATH. */
int llvmbpf_compile_aot(const uint8_t *program, size_t len, uint16_t arch,
                        llvmbpf_buffer *out);
void llvmbpf_compiler_free(llvmbpf_buffer buffer);

#ifdef __cplusplus
}
#endif
#endif
