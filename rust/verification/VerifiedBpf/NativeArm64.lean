import VerifiedBpf.NativeValidatorProofs

open CoreModels Aeneas Aeneas.Std RustM llvmbpf_compiler_core
namespace VerifiedBpf

set_option maxHeartbeats 4000000
set_option maxRecDepth 4096

-- Integer result and flag computation from leanprover/LNSym, Apache-2.0.
-- Copyright (c) 2023 Amazon.com, Inc. or its affiliates. All Rights Reserved.
namespace NativeArm64
open BitVec

structure PState where
  make_pstate ::
  negative : BitVec 1
  zero : BitVec 1
  carry : BitVec 1
  overflow : BitVec 1

open PState

def lsb {n : Nat} (x : BitVec n) (i : Nat) := x.extractLsb' i 1

def AddWithCarry (x : BitVec n) (y : BitVec n) (carry_in : BitVec 1) :
  (BitVec n × PState) :=
  let carry_in_ext := zeroExtend (n + 1) carry_in
  let unsigned_sum :=
    (zeroExtend (n + 1) x) + (zeroExtend (n + 1) y) + carry_in_ext
  let signed_sum :=
    (signExtend (n + 1) x) + (signExtend (n + 1) y) + carry_in_ext
  let result := zeroExtend n unsigned_sum
  let N := lsb result (n - 1)
  let Z := if result = (BitVec.zero n) then 1#1 else 0#1
  let C := if zeroExtend (n + 1) result = unsigned_sum then 0#1 else 1#1
  let V := if signExtend (n + 1) result = signed_sum then 0#1 else 1#1
  (result, (make_pstate N Z C V))

end NativeArm64

theorem arm64_emit_passes_native_validator (source image : Slice Std.U8)
    (h : native.compile_native_aarch64 source = ok (some image)) :
    ∃ code, Payload image code ∧ llvmbpf_runtime_core.validator.verify_native
      2#u32 code 0#usize = ok true :=
  (compiled_checked source 2#u32 image h).2

theorem arm64_add_encoding (buf out : Slice Std.U8)
    (run : aarch64.arithmetic buf true .Add = ok out) :
    out.val = buf.val ++ [41#u8, 1#u8, 10#u8, 139#u8] := by
  simp only [aarch64.arithmetic, ite_true, lift, bind_ok] at run
  erw [bind_ok] at run
  change native.word buf 2332688681#u32 = ok out at run
  unfold native.word at run
  have bytes := triple_post_eq_iff_eq.mp (CoreModels.core.num.U32.to_le_bytes_spec 2332688681#u32)
  rw [bytes, bind_ok] at run
  erw [bind_ok] at run
  rw [push_bytes _ _ _ _ run]
  simp [Aeneas.Std.core.num.U32.to_le_bytes]
  simp [BitVec.toLEBytes]
  exact ⟨rfl, rfl, rfl, rfl⟩

open BitVec in
theorem arm64_add_result {n : Nat} (x y : BitVec n) :
    (NativeArm64.AddWithCarry x y 0#1).fst = alu .Add x y := by
  change _ = x + y
  simp only [NativeArm64.AddWithCarry, zeroExtend, setWidth_zero]
  rw [setWidth_add _ _ (by omega), setWidth_add _ _ (by omega), setWidth_setWidth_of_le _ (by omega),
    setWidth_setWidth_of_le _ (by omega)]
  simp

-- Decode the arithmetic operation after operand loads. The surrounding
-- register-file loads, stores and PC advance are represented at BPF level.
def arm64AddStep (bytes : List Std.U8) (s : State) (dst : Std.U8) (arg : Arg) :
    Option State :=
  if bytes = [41#u8, 1#u8, 10#u8, 139#u8] then
    let x := s.regs dst.val
    let y := operand s arg
    some (writeReg (advance s) dst.val ((fun x y => (NativeArm64.AddWithCarry x y 0#1).fst) x y))
  else none

theorem arm64_add_refines_rfc9669 (buf out : Slice Std.U8)
    (run : aarch64.arithmetic buf true .Add = ok out)
    (o : Oracle) (s : State) (dst : Std.U8) (arg : Arg) (live : s.halted = false) :
    arm64AddStep (out.val.drop buf.val.length) s dst arg =
      some (EbpfSem.step o s (.Arithmetic true .Add dst arg)) := by
  rw [arm64_add_encoding buf out run]
  simp [arm64AddStep, EbpfSem.step, live, arm64_add_result]

end VerifiedBpf
