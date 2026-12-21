# What the AOT proofs establish

Run `verification/check.sh` with the tools pinned in the Rust workflow.
It regenerates both cores in a fresh directory, compares every generated
source and checks the Rust function names against the extracted definitions.
It builds Lean and audits each handwritten theorem and extracted function.
The allowed axioms are `propext`, `Classical.choice` and `Quot.sound`.
Lean 4.36.0 checks the generated definitions and the handwritten proofs.
Extraction covers 70/70 compiler and 25/25 runtime functions. The counts
include the same validator source in both cores. Coverage measures translation
and freshness. It does not imply a complete specification for each function.

## Direct native images

The direct path has no dependence on `print_ir`, `llc` or `ld.lld`. Both
emitters use register slots above a zeroed 512-byte stack. Local calls create
a new frame and leave the caller's slots intact except for the return value.
x86-64 guards division by zero and signed division by minus one. AArch64 uses
the architectural division result and MSUB for remainders. Atomic updates
use locked CMPXCHG on x86-64 and LDAXR/STLXR with DMB ISH on AArch64.

[NativeValidatorProofs.lean](../verification/VerifiedBpf/NativeValidatorProofs.lean)
proves a scan from offset zero to the exact end of the slice. Each successful
step advances by a positive decoded length without passing the end.
A decoded unit must fit entirely within one 256-byte region. The
`restart_boundary` theorem establishes that every region starts at a
boundary reachable from offset zero. For each direct branch the validator
rescans only the target region, reaching the exact destination inside the
payload. This bounds the work per branch and keeps total validation time
linear in the payload size with constant auxiliary storage. The two
`verify_native_no_priv` theorems exclude the named exception opcodes at
decoded unit heads. Fixed internal skips and the indirect call in table
lookups are checked by matching the entire dispatch sequence. The proof
uses the restricted decoder's lengths and branch classification. A separate
proof that the CPU decodes every allowed encoding identically is outstanding.

`compiled_checked` proves that a successful compiler result comes from a
successful program decode and that the extracted runtime verifier accepts
the exact slice after the 32-byte header. This is a postcondition on success.
The compiler performs the check before returning. It does not establish
that emission succeeds for every valid input. The runtime repeats validation
on the private mapping before granting execute permission.

[NativeX86.lean](../verification/VerifiedBpf/NativeX86.lean) and
[NativeArm64.lean](../verification/VerifiedBpf/NativeArm64.lean) establish
the result of the extracted 32-bit and 64-bit arithmetic fragments for
arbitrary operands. This covers the guarded x86 division sequences, AArch64
division and multiply-subtract, masked shifts, moves and sign extension.
These proofs use restricted instruction semantics defined in those files.
Separate ADD64 lemmas use integer result rules from
[x86lean](https://github.com/jyh/x86lean/tree/a27d5c2c185610c1b7aba965b9c9bb9c23b08512/X86)
and [LNSym](https://github.com/leanprover/LNSym/blob/9dbef107d4ffc5d1e9b0816c5b3f70d97c4de57e/Arm/Insts/Common.lean).
The audit verifies SHA-256 digests and verbatim source excerpts. Operand
loads, register writeback and PC advance in these lemmas use BPF operations.
The arithmetic results do not establish CPU semantics for endian conversion,
branches, memory accesses, atomics, table lookups, calls or returns.

The native composition theorem `zero_llvm_end_to_end_refines` is conditional
on `BlockSimulation`. It lifts single-block simulation to arbitrary safe
trace lengths and combines raw decoding, payload acceptance, W^X and
publication. Instantiating that premise for the complete CPU instruction
streams remains open. The direct path still trusts native lowering, frame
setup, packaging, the processor correspondence of the decoder and the
unsafe ABI shell in addition to the CPU, Linux kernel, libc and build tools
(Lean kernel, Charon, Aeneas, Rust compiler). The memory and host contracts
below continue to apply. Do not use the loader as a sandbox.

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
plan. The embedding eBPF verifier must establish pointer validity, stack
depth and absence of conflicting accesses.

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
matches x86-64 and AArch64 under QEMU on both paths (422 comparisons per backend). The suite
also exercises malformed programs, layout and lifecycle failures, and a
real link with retained relocations. The strict loader on both targets rejects malformed direct images in the C test harness. It compares return values, not complete
memory traces. These tests exercise serialization and code generation
outside the proof.

## Trust boundary

* The trusted base includes Lean's kernel, the translation from Rust,
  scalar and collection primitives, and the interpretation of the selected
  RFC and LLVM rules. The relocation values come from the host.
* The semantics share little-endian byte operations, primitive comparisons,
  frame handling, atomic updates and the host oracle. Calls require fresh
  frames, stable tables, valid helper pointers and the specified helper
  effects. Calls suspend the caller until return. Atomics are sequential
  updates in a single execution. Concurrent interference is outside the proof.
* On the optional LLVM path the interpreter handles the generated SSA subset with named temporaries.
  LLVM typing, pointer provenance, the text serializer and function scaffolding,
  `llc`, `ld.lld`, image packaging and the correspondence of native code to the
  program are trusted. Packaging rejects unresolved symbols and relocations.
  The loader accepts trusted images only. A valid header cannot authenticate code.
* [RuntimeProofs.lean](../verification/VerifiedBpf/RuntimeProofs.lean) checks
  parse success, rejection outside the accepted layout, checked page rounding
  and W^X. Publication requires Map, Protect and Sync in order.
  The unsafe shell, Rust and C ABI, Linux mapping operations and hardware
  remain trusted.
* The execution wrapper checks the image and phase and calls the entry.
  The ABI test checks that a helper can change errno. The shared library
  check rejects an errno accessor import. These checks exercise the shell
  outside the extracted safe core.
