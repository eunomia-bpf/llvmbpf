# What the AOT proofs establish

Run `verification/check.sh` with the tools pinned in the Rust workflow.
It regenerates both cores in a fresh directory, compares every generated
source and checks the Rust function names against the extracted definitions.
It builds Lean and audits each handwritten theorem and extracted function.
The allowed axioms are `propext`, `Classical.choice` and `Quot.sound`.
Function coverage measures extraction. It does not imply that each function
has a complete specification.

## From a decoded instruction to a block

`decode_program` checks `valid_prog` and produces a sequence of PCs and
typed `Bpf` instructions. Each invocation of `lower_insn` produces one
fixed-capacity `IrPlan`. An `IrOp` describes one instruction or label.
`Skip` is unused capacity. Temporary names are local to the block.
`print_ir` emits the operations in order, with a common entry, stack setup,
dispatch and failure return.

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
the LangRef. The digests pin the comparison sources. No upstream theorem
or equivalence between the two interpreters is assumed.

## Trust boundary

* The decoder, register checks, jump checks and LDDW pairing are extracted.
  The validator proofs establish structural properties. Correct interpretation
  of raw opcode fields, target and slot numbering against the ISA still needs
  independent review. The step proof begins with typed instructions.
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
* [RuntimeProofs.lean](../verification/VerifiedBpf/RuntimeProofs.lean) checks
  parse success, rejection outside the accepted layout, checked page rounding
  and W^X. Publication requires Map, Protect and Sync in order.
  [MasterNonDestruction.lean](../verification/VerifiedBpf/MasterNonDestruction.lean)
  combines the loader gates with the trace result. The unsafe shell, Rust and
  C ABI, Linux mapping operations and hardware cache visibility remain trusted.
  On AArch64 the shell cleans data lines to PoU, executes DSB, invalidates
  instruction lines, then executes DSB and ISB. The abstract Sync event assumes
  these effects and appropriate synchronization by the caller.
* The execution wrapper checks the image and phase and calls the entry.
  The ABI test checks that a helper can change errno. The shared library
  check rejects an errno accessor import. These checks exercise the shell
  outside the extracted safe core.
