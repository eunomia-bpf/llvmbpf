# Rust AOT compiler and loader

This workspace builds separately from CMake. Use Rust 1.98.1 on Linux and
LLVM 18 tools on PATH. The compiler emits textual IR or a flat native image.
The loader has no allocator or LLVM dependency. See the
[compiler](../include/llvmbpf_compiler.h) and
[runtime](../include/llvmbpf_runtime.h) headers for ownership rules.

## Calling convention

The entry returns a 64-bit word and accepts a memory pointer, byte length
and environment pointer. Helper IDs index a nullable array of five-argument
function pointers. For each nonzero-source LDDW, supply one value in program
order. The compiler core returns the corresponding instruction indices in
`Module.slots`. Missing entries return zero from the current function.
Local calls use a separate zeroed 512-byte stack. Atomics require natural
alignment and use sequential consistency.

The 32-byte little-endian header consists of VBPF, version 1 and architecture
(two 16-bit fields), then six 32-bit fields for entry offset, code size,
minimum helper table length, LDDW count, flags and reserved. Architecture 1
is x86-64 and 2 is AArch64. Flags and reserved must be zero. The payload
contains linked code and read-only data. The loader copies it onto fresh
writable pages, switches them to read-execute and synchronizes AArch64 caches.

## Trust boundary

Only execute trusted images compiled from independently verified programs.
Structural validation checks instruction encodings and control flow. It
cannot establish pointer provenance, memory bounds, termination, recursion
depth or helper behavior. For example, a load through an initially zero
register followed by exit passes structural checks but dereferences address
zero. The header cannot authenticate native instructions. Keep the code,
environment, tables and all reachable memory live throughout execution.
The caller must ensure sufficient stack, alignment, valid memory permissions
and synchronization. Unload only after the last execution. The execution
wrapper restores the incoming errno even if a helper sets a different value.

## Reproducing checks

Run from this directory. Use a scratch directory outside the checkout for
CARGO_TARGET_DIR. The native test builds both shared libraries, checks the
loader's dynamic dependencies and runs the C example. Build the standalone
loader with the exact command in tests/native.sh. Rust consumers depend on
the default library without the standalone panic handler.

```sh
tests/native.sh
tests/conformance.sh x86_64
tests/conformance.sh aarch64
cargo +nightly-2026-11-25 miri test -p llvmbpf-compiler-core -p llvmbpf-runtime-core
```

The conformance scripts use the pinned runner's default v4 groups without
filters. Install Boost program-options and filesystem, CMake and Ninja.
Cross execution needs the AArch64 Rust target, GNU cross compiler and
qemu-user. Compilation runs on the host. The second plugin process receives
the native image on stdin and executes it under QEMU.

## Lean verification

Use cargo-hax 0.5.1 and Lean 4.36.0. The workflow pins downloads and sets up
Lake. Run `verification/check.sh` after setup. To regenerate a core, run
`cargo hax into --output-dir "$out" lean` in its core directory with a fresh
absolute output directory. Copy Extraction.lean, Extraction and Assumptions
from the generated namespace to its counterpart in verification.

The audit compares extracted definitions byte for byte and checks theorem
dependencies. The validator proofs cover the scan,
register rules, LDDW pairing and jump and call targets. Runtime proofs cover
accepted header fields, layout checks, checked rounding and permission
transitions.

EbpfSem defines register and byte-memory operations, 512-byte stack frames,
calls, branches and sequential atomic updates. The register-level block
specification in LlvmIrSem represents undefined behavior and poison explicitly.
Refinement proves equality for arbitrary trace lengths given valid memory
accesses and aligned atomics. It also shows why a null load precludes an
unconditional theorem. MasterNonDestruction combines the extracted loader
gates and the conditional trace theorem.

These are specification-level execution proofs. They share the helper and
memory primitives and assume fresh stack frames and a sequential execution.
There is no proof yet that the extracted emitter produces those blocks or
that the native payload implements them. Text rendering, linking, backend
code generation, OS calls and cache maintenance remain trusted.
