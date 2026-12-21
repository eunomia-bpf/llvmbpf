# llvmbpf

Compile raw, little-endian eBPF instructions to LLVM IR or a flat native
image for Linux x86-64 and AArch64. The compiler, loader and command-line
tool are pure Rust. Cargo builds the workspace without C++ or CMake.

**Run trusted code only.** The compiler checks instruction structure and
control flow. The loader checks the image layout. Neither establishes memory
safety or authenticates native code. Independently verify programs and
supply valid memory for every access before execution.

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
  The compiler totals 978 lines, including 674 in the core.
* [`llvmbpf-runtime`](runtime/) loads a trusted image with `Image::load`.
  The 283-line `no_std` loader needs no allocator or LLVM. Its standalone
  shared library depends only on `libc.so.6`.
* [`llvmbpf-cli`](cli/) combines both libraries. C callers can use the
  [compiler header](include/llvmbpf_compiler.h), [runtime header](include/llvmbpf_runtime.h)
  and [C11 example](tests/abi.c). See [tests/native.sh](tests/native.sh)
  for the standalone build. Rust callers use the default runtime features.

## Verification

[Proof scope and assumptions](docs/verification.md) describes the Lean 4.36.0
proofs of decoding, lowering, call frames and code publication. The proofs
assume permitted memory accesses and host behavior. The Rust-to-Lean translation,
IR printer, LLVM backend, image packaging, unsafe loader code, OS and hardware
remain trusted. Native execution is checked separately.

| Check | Result |
| --- | --- |
| Lean kernel | 66 theorems using only `propext`, `Classical.choice` and `Quot.sound` |
| Fresh extraction | 16/16 compiler and 7/7 runtime functions, byte-exact sources and pinned lean-mlir snippets |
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
cargo +nightly-2026-11-25 miri test -p llvmbpf-compiler-core -p llvmbpf-runtime-core
verification/check.sh
tests/verify_e2e.sh
```

## Migrating from the legacy VM

The legacy C++/CMake/GPU implementation is preserved at [`legacy-cpp-v0.1`](https://github.com/eunomia-bpf/llvmbpf/tree/legacy-cpp-v0.1).

Keep [bpftime](https://github.com/eunomia-bpf/bpftime)'s `vm/llvm-jit`
submodule on its existing revision until its consumers migrate. Advancing
it to this workspace removes the `llvmbpf_vm` build target, `llvmbpf.hpp`
and the root `llvmbpf` Cargo package. CPU AOT callers must adapt to the
`compiler/` and `runtime/` crates and the flat image format. CUDA and ROCm
attach still need separate replacements for PTX generation and device IR.
This workspace has no PTX, SPIR-V or AMDGPU backend.
