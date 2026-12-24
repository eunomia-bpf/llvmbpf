# What the AOT proofs establish

Run `verification/check.sh` from the repository root with the tools pinned in the
[workflow](../.github/workflows/rust-verified-aot.yml).
It regenerates all four workspace crates (`llvmbpf-compiler`, `llvmbpf-runtime`,
`llvmbpf-cli`, and `llvmbpf-conformance-plugin`) in a fresh directory, compares
every generated source with zero external assumptions, and builds Lean.
`VerifiedBpf.lean` runs a compile-time meta-audit enforcing 100% extracted
function coverage (**112/112 production functions, 188/188 including loops**
across all four crates, 4,821 audited declarations) and verifying that every
theorem and extracted definition uses only the standard axioms `propext`,
`Classical.choice` and `Quot.sound`. All six safe-core modules
(`runtime/src/loader.rs`, `compiler/src/{core,ir_emit,pipeline}.rs`,
`cli/src/logic.rs`, `plugin/src/logic.rs`) carry compiler-enforced
`#![forbid(unsafe_code)]`.

In addition, `verification/flow.py` extracts a full-crate Charon ULLBC
control-flow graph (`VerifiedBpf/Runtime.lean`) covering **212 distinct MIR
bodies across all 11/11 production `.rs` files** (zero unmodeled files), and
`VerifiedBpf/RuntimeOrder.lean` proves **24 kernel-checked `Requires`
call-ordering theorems** directly on the compiled MIR of all five `unsafe`
boundary files (`runtime/src/sys.rs`, `compiler/src/sys.rs`,
`compiler/src/object.rs`, `cli/src/main.rs`, `plugin/src/main.rs`). Across both
layers, Lean 4.36.0 checks **139 audited theorems** (141 including the two CFG
cut-soundness lemmas in `Flow.lean`) covering RFC 9669 decoding, stack bounds,
SSA well-formedness, LLVM IR emission, compiler pipeline cleanup and zero LLVM
handle leaks, runtime W^X loader/unloader safety, CLI/plugin orchestration, and
MIR call ordering. Function coverage measures extraction; it does not imply that
each function has a complete specification.

## Direct frame-pointer bounds

[StackBounds.lean](../verification/VerifiedBpf/StackBounds.lean) proves the
extracted `stack_bounds` and `stack_access_ok` checks, which `valid_at` applies
to every validated instruction. `directAccess` enumerates the exact byte sizes
of all accepted direct memory opcodes, including signed loads, register and
immediate stores, and 32/64-bit atomics. `validated_stack_frame_sound` lifts
validation to every instruction boundary and every accessed byte: its index
relative to the allocation start is at least zero and less than 512.
The check widens the signed offset to i32 before adding the access size.

Only loads with source r10 and stores/atomics with destination r10 receive
this bound. Other pointer bases and aliases retain their existing semantics.
This is a proof of frame-range containment, not a complete pointer or permission
verifier; alignment, aliases, external memory and helper behavior remain host
obligations.

## Raw bytes and lowering

[Rfc9669.lean](../verification/VerifiedBpf/Rfc9669.lean) specifies the
little-endian v4 subset accepted by this compiler. It reads the byte slice
at eight times the instruction index, splits register nibbles, assembles
signed offsets and immediates, and reads the high immediate of LDDW from
the next slot. The opcode table defines the register and immediate forms,
memory widths, fetch flag, call kind and relative targets. It does not call
the Rust decoder. It shares checked scalar operations and the instruction
datatype with extraction. Its default cases are meaningful only after
validation. Nonzero-source LDDW uses a relocation index supplied by the ABI.

* `fields_exact` and `instruction_exact` prove equality of the two decoders
  for any slice, PC and slot index. `raw_decode_sound` follows the extracted
  loop, proving that every emitted entry agrees with a validated raw
  instruction at that PC. The listing reconstructs the dense slot table in order. It proves soundness on success, not acceptance
  of every possible RFC encoding.
* [SsaWf.lean](../verification/VerifiedBpf/SsaWf.lean) checks definition
  order, uniqueness, implicit address and call operands, widths, guard
  successors, block termination and the call resume sequence. The proof
  obtains the width restriction from validation. Arbitrary hand-built
  `Bpf` values can contain invalid widths.
* [CallFrames.lean](../verification/VerifiedBpf/CallFrames.lean) proves
  that ordinary steps preserve r10. A local call installs a new frame.
  Exit and a failed table guard can pop one. Induction on balanced
  executions shows that a matching exit restores r6 through r10, the
  caller PC plus one and the enclosing frames, and delivers r0.

Each `IrPlan` is a fixed-capacity sequence of operations and labels.
`Skip` is unused capacity. The printer emits blocks with a common entry,
stack setup, dispatch and failure return.

[Refinement.lean](../verification/VerifiedBpf/Refinement.lean) uses the
extracted Rust function directly. Both sides start with the same decoded
instruction and arbitrary register contents.

* `extracted_lower_step_refines` evaluates the actual plan with `runOp`
  and proves equality with `EbpfSem.step` for a running state satisfying
  `permitted`. The state includes the PC, registers, byte memory, call frames
  and halt flag.
* `extracted_lower_ub_free` exhibits the returned plan and a value result,
  excluding both immediate undefined behavior and poison.
* `extracted_lower_trace_refines` uses the extracted program decoder,
  establishes validator success and lifts the step result by induction for
  every natural number of steps. At each running step the PC must name a
  decoded instruction and its memory access must be permitted. Halted
  executions stay halted. The theorem makes no termination claim.

The integer proof covers all operand values. Loads and stores require a
live range of the appropriate size and permissions. Atomics also require
natural alignment and read/write permission. Structural validation alone
cannot supply these hypotheses. For example, a doubleword load through
an initially zero r3 followed by exit passes the structural scan.
`invalid_read_ub` proves the result for a denied null load on the extracted
plan. The embedding eBPF verifier must establish pointer validity for aliases and
other bases, call depth and absence of conflicting accesses.

## Integer semantics and provenance

[LlvmIrSem.lean](../verification/VerifiedBpf/LlvmIrSem.lean) interprets the
emitted integer subset with `BitVec`, using separate value, poison and UB
outcomes. The interpreter stops on the first produced poison. No generated
arithmetic instruction carries `nsw`, `nuw` or `exact`.

| LLVM rule | Operation in the proof |
| --- | --- |
| [Integer arithmetic](https://llvm.org/docs/LangRef.html#add-instruction) | Add, subtract and multiply wrap at the instruction width. |
| [Shifts](https://llvm.org/docs/LangRef.html#shl-instruction) | A count at least the width produces poison. The plan masks the count with 31 or 63. |
| [Division](https://llvm.org/docs/LangRef.html#sdiv-instruction) and [remainder](https://llvm.org/docs/LangRef.html#srem-instruction) | Zero divisors and signed minimum with divisor −1 give immediate UB. The plan selects a safe divisor before the operation. |
| [Branch](https://llvm.org/docs/LangRef.html#br-instruction) | A poison condition gives UB. |

The audit checks SHA-256 digests for
[Poison.lean](https://github.com/opencompl/lean-mlir/blob/b8c4a771319a044854a4bbb49b8821381ef86ff8/LeanMLIR/LeanMLIR/Util/Poison.lean)
and [Semantics.lean](https://github.com/opencompl/lean-mlir/blob/b8c4a771319a044854a4bbb49b8821381ef86ff8/LeanMLIR/LeanMLIR/Dialects/LLVM/Semantics.lean).
The reference uses `PoisonOr` for wrapping arithmetic and oversized shifts.
Its `udiv?`, `urem?`, `sdiv?` and `srem?` return poison on the invalid cases
above at widths 32 and 64. We classify those cases as immediate UB following
the LangRef.

[LeanMlirRefinement.lean](../verification/VerifiedBpf/LeanMlirRefinement.lean)
embeds the declarations. The audit also authenticates
[ForStd.lean](https://github.com/opencompl/lean-mlir/blob/b8c4a771319a044854a4bbb49b8821381ef86ff8/SSA/Projects/InstCombine/ForStd.lean)
and compares the reconstructed source block byte for byte.
`binary_refines` proves equality after strengthening division and remainder
poison to immediate UB. `compare_refines` covers ten predicates and the
AND/NE expansion of JSET. `pinned_op_eq` substitutes these operations in
the plan evaluator. `raw_bytes_end_to_end_refines` gives a wire-level
trace to the same final state for every safe decoded trace length.

## Publication and execution

[WeakMemory.lean](../verification/VerifiedBpf/WeakMemory.lean) treats each
byte as a separate coherence location and the mapping permissions as a
descriptor. There is no bound on readers, processors or events. Under
release/acquire handoff, exclusive ownership until quiescence and the
specified ordering laws, a reader sees RX and every byte from the copy.
An older source contradicts coherence. A later write would have to follow
the fetch, contradicting the prohibition on reading from the future.

For x86-64 the proof assumes coherent instruction visibility for ordered
publication of fresh code. For AArch64 it uses per-line DC CVAU, DSB ISH,
IC IVAU, DSB ISH and ISB, then a reader-side ISB after handoff. The host
must publish the handle safely and ensure the executing core is synchronized,
including across migration. Linux permission visibility, cache-line
coverage and the architectural effects of barriers are assumptions.
The graph proof does not derive these laws from hardware or kernel sources.
[The combined theorem](../verification/VerifiedBpf/MasterNonDestruction.lean)
connects the parsed payload bytes to the graph and includes the decoder,
SSA, execution, frame and W^X results.

## Differential evidence

`tests/verify_e2e.sh` checks 211 distinct IR modules with LLVM 18
`opt -passes=verify`. Each of the 211 return values from the Lean executable
matches both x86-64 and AArch64 under QEMU (422 comparisons). The suite
also exercises malformed programs, layout and lifecycle failures, and a
real link with retained relocations. It compares return values, not complete
memory traces. These tests exercise serialization and code generation
outside the proof.

## Running the Lean interpreter

From `verification/`, run
`lake exe bpf-check b70000002a0000009500000000000000 00 0 4096 1`
to print 42. Supply program hex, memory hex starting at address 4096,
then decimal r0 through r10 (omitted registers default to zero). This test
driver provides the sum helper at index 1 and slot 0 with value 40.
Its 100,000-step execution limit does not bound the trace theorem.

## Calling convention and image format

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

### Caller responsibilities

Only execute trusted images compiled from independently verified programs.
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

## Trust boundary

* The trusted base includes Lean's kernel, the translation from Rust,
  scalar and collection primitives, and the interpretation of the selected
  RFC and LLVM rules. The relocation values come from the host.
* The semantics share little-endian byte operations, primitive comparisons,
  frame handling, atomic updates and the host oracle. Calls require fresh
  frames, stable tables, valid helper pointers and the specified helper
  effects. Calls suspend the caller until return. Atomics are sequential
  updates in a single execution. Concurrent interference is outside the proof.
* The interpreter handles the generated SSA subset with named temporaries.
  LLVM typing, pointer provenance, the text serializer and function scaffolding,
  `llc`, `ld.lld`, image packaging and the correspondence of native code to the
  program are trusted. Packaging rejects unresolved symbols and relocations.
  The loader accepts trusted images only. A valid header cannot authenticate code.
* [RuntimeProofs.lean](../verification/VerifiedBpf/RuntimeProofs.lean) and
  [RuntimeLoaderProofs.lean](../verification/VerifiedBpf/RuntimeLoaderProofs.lean)
  check parse success, rejection outside the accepted layout, checked page
  rounding, W^X transitions, and full load/exec/unload orchestration.
  Publication requires Map, Protect and Sync in order.
  [RuntimeOrder.lean](../verification/VerifiedBpf/RuntimeOrder.lean) proves 24
  control-flow dominance (`Requires`) theorems directly on the x86-64 Linux
  host Charon ULLBC MIR of the unsafe shell (`runtime/src/sys.rs`,
  `compiler/src/sys.rs`, `compiler/src/object.rs`, `cli/src/main.rs`,
  `plugin/src/main.rs`), certifying that key argument validations, null checks,
  slice constructions, handle replacements, and cleanup calls execute on every
  control-flow and unwind path before the guarded FFI or OS operations.
  Branch-condition polarity, AArch64-only `#[cfg(target_arch = "aarch64")]`
  inline assembly, remaining FFI interiors, Rust/C ABI lowering, Linux kernel
  syscalls, `libLLVM`, and hardware remain trusted.
* The execution wrapper checks the image and phase and calls the entry.
  The ABI test checks that a helper can change errno. The shared library
  check rejects an errno accessor import. These checks exercise the shell
  outside the extracted safe core.
