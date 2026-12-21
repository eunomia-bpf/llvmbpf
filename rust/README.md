# Rust native compiler and loader

Use Rust 1.98.1 on Linux. The default conformance path uses
`llvmbpf_compile_native` and `llvmbpf_rt_load`. The safe compiler core
decodes the program and emits x86-64 or little-endian AArch64 bytes directly.
It never serializes IR or launches external tools. The runtime has no
allocator or LLVM dependency. See the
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
is x86-64 and 2 is AArch64. Flags and reserved must be zero. Direct images
have entry offset zero and contain only instructions. The compiler records
byte offsets in a layout pass and emits fixed-length relative branches
in a second pass. It inserts NOPs as needed so that no decoded unit crosses
a 256-byte boundary. Each branch destination can then be checked by scanning
at most one such region. Code size is limited to less than 128 MiB for the AArch64
branch range. The loader copies it onto fresh
writable pages, switches them to read-execute and synchronizes AArch64 caches.

The optional `llvmbpf_compile_aot` API requires LLVM tools on PATH and
can produce linked code with embedded data. For authenticated LLVM output
use `llvmbpf_rt_load_trusted_aot` or `Image::load_trusted_aot`. This entry
checks the layout and skips instruction validation. The caller selects it
explicitly. No image header can request that behavior from the default loader.

## Trust boundary

Only execute trusted images compiled from independently verified programs.
The strict loader scans the copied instructions before changing permissions.
Its allowlist is specific to the direct backend. A complete guarded table
lookup forms one unit, so a direct branch cannot enter its middle. This is
a structural check. It cannot prove the integrity of saved return addresses,
the provenance of the environment pointer or equivalence to the source.
Structural validation checks instruction encodings and control flow. It
cannot establish pointer provenance, memory bounds, termination, recursion
depth or helper behavior. For example, a load through an initially zero
register followed by exit passes structural checks but dereferences address
zero. The header cannot authenticate native instructions. Keep the code,
environment, tables and all reachable memory live throughout execution.
The caller must ensure sufficient stack, alignment, valid memory permissions
and synchronization. Publish with release/acquire ordering. Unload only
after the last execution. Null, zero-initialized and unloaded handles
return zero. Non-null pointers must still address live handle storage. The execution
wrapper leaves changes to errno made by helpers visible to the caller.

## Reproducing checks

Run from this directory with LLVM 18 on PATH for the optional backend tests. Use a scratch directory outside the checkout for
CARGO_TARGET_DIR. The native test builds both shared libraries, checks the
loader's dynamic dependencies and runs the C example. Build the standalone
loader with the exact command in tests/native.sh. Rust consumers depend on
the default library without the standalone panic handler.

```sh
tests/native.sh
tests/conformance.sh x86_64
tests/conformance.sh aarch64
tests/verify_e2e.sh
cargo +nightly-2026-11-25 miri test -p llvmbpf-compiler-core -p llvmbpf-runtime-core
```

The conformance scripts use the pinned runner's default v4 groups without
filters for both backends. Install Boost program-options and filesystem, CMake and Ninja.
Cross execution needs the AArch64 Rust target, GNU cross compiler and
qemu-user. Compilation runs on the host. The second plugin process receives
the native image on stdin and executes it under QEMU.

## Lean verification

Use cargo-hax 0.5.1 and Lean 4.36.0. The workflow pins downloads and sets up
Lake. Run `verification/check.sh` after setup. To regenerate a core, run
`cargo hax into --output-dir "$out" lean` in its core directory with a fresh
absolute output directory. Copy Extraction.lean, Extraction and Assumptions
from the generated namespace to its counterpart in verification.

The audit checks 66 theorems, 16/16 compiler functions and 7/7 runtime
functions, byte-exact extraction and embedded upstream declarations.
Both v4 runs passed 312/312. The differential suite needs the Lean setup
and both target toolchains. It verified 211 LLVM modules and matched all
211 Lean returns on each architecture.

From `verification/`, run
`lake exe bpf-check b70000002a0000009500000000000000 00 0 4096 1`
to print 42. Supply program hex, memory hex starting at address 4096,
then decimal r0 through r10 (omitted registers default to zero). This test
driver provides the sum helper at index 1 and slot 0 with value 40.
Its 100,000-step execution limit does not bound the trace theorem.
See [verification scope and assumptions](docs/verification.md)
for the statement about lowering, the memory contract and the trusted code.
