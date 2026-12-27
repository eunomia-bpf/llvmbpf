# llvmbpf

Compile raw, little-endian eBPF instructions to LLVM IR or a flat native
image for Linux x86-64 and AArch64. The compiler, loader and command-line
tool are pure Rust: zero C++ sources, zero CMake build files. Relocatable ELF
emission runs in process through dynamically loaded `libLLVM`. The flat image
backend uses LLVM command-line tools.

**Run trusted code only.** The compiler checks instruction structure,
control flow and the full byte range of direct r10 accesses to its 512-byte frame. The loader checks the image layout. Neither establishes memory
safety or authenticates native code. Independently verify programs and
supply valid memory for every access before execution.

## Install

Once the first version is published, Rust applications can use:

```bash
cargo add llvmbpf-compiler llvmbpf-runtime
cargo install llvmbpf-cli --locked
```

For C libraries and the CLI, download the matching Linux x86-64 or AArch64 SDK
from [GitHub Releases](https://github.com/eunomia-bpf/llvmbpf/releases), verify
`SHA256SUMS`, extract it and add its `bin` directory to PATH. Install LLVM 18
and lld 18; see [release instructions](docs/releasing.md) for dependencies,
static linking and provenance verification. These installation channels are
prepared for the first release; source builds work today.

## Quickstart

On Ubuntu 24.04 with rustup, install the Rust and LLVM tools and compile
a program that sets r0 to 42 and exits. Use Bash from the repository root.

```bash
sudo apt-get install -y build-essential llvm-18 lld-18
export PATH=/usr/lib/llvm-18/bin:$PATH
rustup toolchain install 1.98.1 --profile minimal --component rustfmt,clippy
export RUSTUP_TOOLCHAIN=1.98.1
cargo test --workspace
cargo build --release -p llvmbpf-cli
export PATH="$(realpath "${CARGO_TARGET_DIR:-target}")/release:$PATH"
printf '\xb7\x00\x00\x00\x2a\x00\x00\x00\x95\x00\x00\x00\x00\x00\x00\x00' > prog.bin
llvmbpf emit-ir prog.bin > prog.ll
llvmbpf compile-aot prog.bin prog.vbpf
llvmbpf run prog.vbpf  # prints 42
```

| Command | Behavior |
| --- | --- |
| `emit-ir <prog.bin>` | Print the IR after `opt -passes=verify` succeeds. |
| `compile-aot <prog.bin> <out.vbpf> [--arch x86_64\|aarch64]` | Produce an Option A image for the host or the specified target. |
| `run <prog.vbpf> [mem_hex]` | Execute on the matching host and print the unsigned result in decimal. Supply two hex digits per byte, for example `2aff`. |

The CLI accepts raw instructions, without an ELF container. It supplies
an empty buffer by default and no helpers or relocation values.

## Embed llvmbpf

* [`llvmbpf-compiler`](compiler/) exposes `emit_llvm_ir` and `compile_aot`.
  The AOT backend runs `llc` and `ld.lld`, checks for remaining relocations
  with `llvm-readelf` and extracts the payload with `llvm-objcopy`.
  For standalone programs, `emit_llvm_ir_with_options(bytes, &options)`
  emits target-independent IR and `compile_aot_object(bytes, arch, &options)`
  returns relocatable ELF through in-process `libLLVM`, without child processes. C callers pass `llvmbpf_options` to
  `llvmbpf_emit_with_options` with arch 0 for IR, 1 for x86-64 or 2 for AArch64.
* [`llvmbpf-runtime`](runtime/) loads a trusted image with `Image::load`.
  The `no_std` loader needs no allocator or LLVM. Its standalone
  shared library depends only on `libc.so.6`.
* [`llvmbpf-cli`](cli/) combines both libraries. C callers can use the
  [compiler header](include/llvmbpf_compiler.h), [runtime header](include/llvmbpf_runtime.h)
  and [C11 example](tests/abi.c). See [tests/native.sh](tests/native.sh)
  for the standalone build. Rust callers use the default runtime features.

### Standalone bindings

`Options::default()` exports `bpf_main(ptr, i64) -> i64`. Set `entry` to rename
it and `context_only` to omit the length and start r2 at zero. Each referenced
helper takes five i64 arguments and returns i64. `helper_name(id)` may override
`_bpf_helper_ext_NNNN`. Use distinct ASCII C identifiers for entries and helpers.
Standalone emission rejects local subprogram calls. The original APIs retain
their environment tables, local calls and flat image format.

IR represents pseudo LDDW addresses as external byte globals prefixed with
`__llvmbpf_pseudo_`, such as `map_fd_00000007` and `map_value_fd_00000007_off_fffffffe`.
Set `symbolic_constants` to expose ordinary LDDW literals as `const64_<hex>` too.
For ELF, map FDs are handles and map values call `__lddw_helper_map_val(i64)`
before adding the signed offset. Other pseudo symbols require a matching linker.
For either output, `resolve_lddw(src_reg, id)` can bind all six pseudo kinds at
compile time. Return the base for kinds 2 and 6, as emission adds the offset.

## Verification

[Proof scope and assumptions](docs/verification.md) documents what Lean 4.36.0
proves and what remains in the trusted computing base. All six extracted
safe-core modules enforce `#![forbid(unsafe_code)]`, while the Rust-to-Lean
translation, LLVM IR text serialization semantics, LLVM backend, unsafe OS/FFI
interiors and hardware remain trusted.

Direct r10 loads, stores and atomics must satisfy `offset >= -512` and
`offset + access_size <= 0` for access sizes 1, 2, 4 or 8. Lean proves every
accessed byte lies inside that allocation. Aliases and other pointer bases
still require an embedding verifier; the proofs assume permitted memory
accesses and host behavior. Native execution is checked separately.

| Check | Result |
| --- | --- |
| Lean kernel | 156 audited theorems (160 including `Flow.lean` CFG lemmas) using only `propext`, `Classical.choice` and `Quot.sound` |
| Extracted safe core (Aeneas/Hax) | 113 safe-core functions (191 including loops) across all 4 crates (`llvmbpf-compiler`, `llvmbpf-runtime`, `llvmbpf-cli`, `llvmbpf-conformance-plugin`), 0 external assumptions, pinned lean-mlir snippets; reachability audit checks every extracted function is reachable from theorem statements (see [scope](docs/verification.md) for what is semantically proved vs. trusted) |
| Unsafe-boundary CFG (Charon ULLBC) | 241 distinct MIR bodies extracted across all 11 production `.rs` files, with 24 `Requires` call-ordering theorems and 10 `GuardedBy` guard-polarity theorems on the unsafe FFI/OS entry points |
| [bpf_conformance](https://github.com/Alan-Jowett/bpf_conformance) v4 | 312/312 on x86-64 and 312/312 on AArch64 under QEMU, no exclusions |
| Differential suite | 211/211 verified IR modules and 422/422 return values matching Lean, plus rejection tests |

### Reproduce the checks

Use an x86-64 Linux host. Only the external conformance runner uses CMake,
in a temporary directory outside the checkout. Install the pinned Lean and
cargo-hax tools and initialize Lake as shown in the [workflow](.github/workflows/rust-verified-aot.yml)
before the final two checks.

```bash
sudo apt-get install -y cmake ninja-build libboost-program-options-dev libboost-filesystem-dev gcc-aarch64-linux-gnu qemu-user
rustup target add aarch64-unknown-linux-gnu
rustup toolchain install nightly-2026-11-25 --profile minimal --component miri,rust-src
tests/native.sh
tests/conformance.sh x86_64
tests/conformance.sh aarch64
tests/package.sh
cargo +nightly-2026-11-25 miri test -p llvmbpf-compiler --lib --test bounds && cargo +nightly-2026-11-25 miri test -p llvmbpf-runtime --lib
verification/check.sh
tests/verify_e2e.sh
```

## Migrating from the legacy VM

The legacy C++/CMake/GPU implementation is preserved at [`legacy-cpp-v0.1`](https://github.com/eunomia-bpf/llvmbpf/tree/legacy-cpp-v0.1).

Keep [bpftime](https://github.com/eunomia-bpf/bpftime)'s `vm/llvm-jit`
submodule on its existing revision until its consumers migrate. Advancing
it to this workspace removes the `llvmbpf_vm` build target, `llvmbpf.hpp`
and the root `llvmbpf` Cargo package. CPU AOT callers can use relocatable
objects with their own loader. Device callers can bind the standalone IR
symbols and apply their own target layout, address spaces and lowering.
This workspace has no PTX, SPIR-V or AMDGPU backend.
