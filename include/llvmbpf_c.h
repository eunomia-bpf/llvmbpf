#ifndef LLVMBPF_C_H
#define LLVMBPF_C_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#define LLVMBPF_NOEXCEPT noexcept
#else
#define LLVMBPF_NOEXCEPT
#endif

/* Each call returns zero or a negative error code. Calls other than
 * llvmbpf_exec preserve errno.
 * error is optional. Other pointers must refer to live, appropriately sized
 * storage. Use a VM exclusively and never reenter it from a callback. */
typedef struct llvmbpf_handle llvmbpf_handle;
typedef struct {
	char message[512];
} llvmbpf_error;

typedef uint64_t (*llvmbpf_helper)(uint64_t, uint64_t, uint64_t, uint64_t,
				   uint64_t);
typedef struct {
	uint64_t (*map_by_fd)(uint32_t);
	uint64_t (*map_by_idx)(uint32_t);
	uint64_t (*map_val)(uint64_t);
	uint64_t (*var_addr)(uint32_t);
	uint64_t (*code_addr)(uint32_t);
} llvmbpf_lddw_handlers;

int llvmbpf_create(llvmbpf_handle **out, llvmbpf_error *error);
int llvmbpf_destroy(llvmbpf_handle *vm, llvmbpf_error *error);

/* Callbacks must remain callable until destruction and must not unwind.
 * name is a NUL-terminated string. Configuration freezes after linking. */
int llvmbpf_register_helper(llvmbpf_handle *vm, uint32_t index,
			    const char *name, llvmbpf_helper helper,
			    llvmbpf_error *error);
int llvmbpf_set_lddw_handlers(llvmbpf_handle *vm,
			      llvmbpf_lddw_handlers handlers,
			      llvmbpf_error *error);

/* Copies a naturally aligned sequence of 1..1,000,000 eight-byte instructions.
 * Structural checks do not verify the safety of executing the program. */
int llvmbpf_load_code(llvmbpf_handle *vm, const uint8_t *code, size_t len,
		      llvmbpf_error *error);
/* The output remains valid until the next AOT compilation or VM destruction. */
int llvmbpf_compile_aot(llvmbpf_handle *vm, const uint8_t **data, size_t *len,
			llvmbpf_error *error);
int llvmbpf_compile(llvmbpf_handle *vm, llvmbpf_error *error);

/* Load only trusted native objects with the correct host ABI. Input is copied.
 * Execute only verified programs with valid memory and helper arguments. */
int llvmbpf_load_aot_object(llvmbpf_handle *vm, const uint8_t *data, size_t len,
			    llvmbpf_error *error);

/* Requires a successful llvmbpf_compile or llvmbpf_load_aot_object.
 * Returns -EINVAL for an unlinked VM or invalid arguments. Execution never
 * compiles or touches errno. Changes made by the program or helpers remain
 * visible to the caller. */
int llvmbpf_exec(llvmbpf_handle *vm, void *mem, size_t len, uint64_t *result,
		 llvmbpf_error *error) LLVMBPF_NOEXCEPT;

#undef LLVMBPF_NOEXCEPT
#ifdef __cplusplus
}
#endif
#endif
