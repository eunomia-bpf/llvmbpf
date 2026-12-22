#ifndef LLVMBPF_COMPILER_H
#define LLVMBPF_COMPILER_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct llvmbpf_buffer {
    uint8_t *data;
    size_t len;
} llvmbpf_buffer;

/* Return 0 on success. Free the length-delimited result exactly once. */
int llvmbpf_emit_llvm_ir(const uint8_t *program, size_t len, llvmbpf_buffer *out);
/* arch 1 selects x86-64, 2 selects little-endian AArch64. */
int llvmbpf_compile_aot(const uint8_t *program, size_t len, uint16_t arch,
                        llvmbpf_buffer *out);
/* Zero-initialize for bpf_main(context, length) and _bpf_helper_ext_NNNN.
 * Names are borrowed C identifiers, valid through the call. A null helper
 * name selects the default. resolve_lddw(src_reg, id) supplies the base
 * for kinds 1..6; the signed offset is added for kinds 2 and 6. */
typedef struct llvmbpf_options {
    const char *entry;
    const char *(*helper_name)(uint32_t id);
    uint64_t (*resolve_lddw)(uint8_t src_reg, uint32_t id);
    bool context_only;
    bool symbolic_constants;
} llvmbpf_options;

/* arch 0 emits IR. With options, arch 1 (x86-64), 2 (AArch64) or 3 (RISC-V64)
 * emits relocatable ELF. NULL options select the original environment ABI
 * and flat image format for arch 1 or 2 only. */
int llvmbpf_emit_with_options(const uint8_t *program, size_t len, uint16_t arch,
                              const llvmbpf_options *options, llvmbpf_buffer *out);
void llvmbpf_compiler_free(llvmbpf_buffer buffer);

#endif
