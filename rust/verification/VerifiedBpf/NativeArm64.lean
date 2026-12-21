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

def armMath {n : Nat} (x y : BitVec n) (insn : Nat) : Option (BitVec n) :=
  let count := (y &&& BitVec.ofNat n (n - 1)).toNat
  match insn with
  | 0x0b0a0129 => some (x + y)
  | 0x4b0a0129 => some (x - y)
  | 0x1b0a7d29 => some (x * y)
  | 0x2a0a0129 => some (x ||| y)
  | 0x0a0a0129 => some (x &&& y)
  | 0x4a0a0129 => some (x ^^^ y)
  | 0x1aca2129 => some (x <<< count)
  | 0x1aca2529 => some (x >>> count)
  | 0x1aca2929 => some (x.sshiftRight count)
  | 0x4b0903e9 => some (-x)
  | 0x2a0a03e9 => some y
  | 0x13001d49 | 0x13401d49 => some ((y.setWidth 8).signExtend n)
  | 0x13003d49 | 0x13403d49 => some ((y.setWidth 16).signExtend n)
  | 0x13407d49 => some ((y.setWidth 32).signExtend n)
  | _ => none

def armArithmetic (bytes : List Std.U8) (x y : BitVec 64) : Option (BitVec 64) :=
  match bytes.map UScalar.val with
  | [a,b,c,d] =>
    let low := a + 256 * (b + 256 * (c + 256 * (d % 128)))
    if d ≥ 128 then armMath x y low
    else (armMath (x.setWidth 32) (y.setWidth 32) low).map (BitVec.setWidth 64)
  | _ => none

theorem appended_word (buf out : Slice Std.U8) (value : Std.U32)
    (run : native.word buf value = ok out) :
    out.val = buf.val ++ value.bv.toLEBytes.map (fun b => (⟨b⟩ : Std.U8)) := by
  unfold native.word at run
  have bytes := triple_post_eq_iff_eq.mp (CoreModels.core.num.U32.to_le_bytes_spec value)
  rw [bytes, bind_ok] at run
  erw [bind_ok] at run
  rw [push_bytes _ _ _ _ run]
  simp [Aeneas.Std.core.num.U32.to_le_bytes]

theorem arm_arithmetic_result (buf out : Slice Std.U8) (op : Alu) (wide : Bool)
    (allowed : directArithmetic wide op) (run : aarch64.arithmetic buf wide op = ok out)
    (x y : BitVec 64) :
    armArithmetic (out.val.drop buf.val.length) x y =
      some (if wide then alu op x y else (alu op (x.setWidth 32) (y.setWidth 32)).setWidth 64) := by
  cases wide <;> cases op <;> simp [directArithmetic] at allowed
  all_goals
    rcases allowed with rfl | rfl | rfl
  all_goals
    simp only [aarch64.arithmetic, ite_true, Bool.false_eq_true, ite_false, lift, bind_ok] at run
    try erw [bind_ok] at run
    try split at run
  all_goals
    simp_all (config := {decide := true}) only
  all_goals
    repeat' erw [bind_ok] at run
    rw [appended_word buf out _ run, List.drop_left]
    simp [BitVec.toLEBytes]
    rfl

theorem unsigned_msub {n} (x y : BitVec n) : x - y * (x.udiv y) = x % y := by
  have eq := congrArg (BitVec.ofNat n) (Nat.mod_add_div x.toNat y.toNat)
  rw [BitVec.ofNat_add, BitVec.ofNat_mul, BitVec.ofNat_toNat, BitVec.setWidth_eq,
    BitVec.ofNat_toNat, BitVec.setWidth_eq, ← BitVec.udiv_def, ← BitVec.umod_def] at eq
  exact (congrArg (fun z => z - y * (x / y)) eq.symm).trans (BitVec.add_sub_cancel _ _)

theorem signed_msub {n} (x y : BitVec n) : x - y * (x.sdiv y) = x.srem y := by
  rw [BitVec.sdiv_eq, BitVec.srem_eq]
  cases x.msb <;> cases y.msb <;>
    simp only [← unsigned_msub, BitVec.neg_mul, BitVec.mul_neg, BitVec.neg_add,
      BitVec.neg_neg, BitVec.sub_eq_add_neg]

def armDivide {n} (signed rem : Bool) (x y : BitVec n) :=
  let q := if signed then x.sdiv y else x.udiv y
  if rem then x - y * q else q

theorem arm_divide_result {n} (width : n = 32 ∨ n = 64)
    (signed rem : Bool) (x y : BitVec n) :
    armDivide signed rem x y = ebpfDiv signed rem x y := by
  cases signed <;> cases rem <;>
    simp only [armDivide, Bool.false_eq_true, ite_false, ite_true, signed_msub, unsigned_msub]
  all_goals
    unfold ebpfDiv
    split
    · subst y
      simp
    split
    case isFalse => rfl
  all_goals
    rename_i exceptional
    simp at exceptional
  all_goals
    rename_i exceptional
    obtain ⟨rfl, rfl⟩ := exceptional
    rcases width with rfl | rfl <;> decide

def armDivPair (bytes : List Std.U8) (x y : BitVec 64) : Option (BitVec 64) :=
  match bytes.map UScalar.val with
  | [0x2b, div, 0xca, size, a, b, c, d] =>
    let signed := div == 0x0d
    let rem := [a,b,c,d] == [0x69, 0xa5, 0x0a, size + 1]
    if (signed || div == 9) && (rem || [a,b,c,d] == [0xe9,3,11,size + 16]) then
      if size == 0x9a then some (armDivide signed rem x y)
      else if size == 0x1a then
        some ((armDivide signed rem (x.setWidth 32) (y.setWidth 32)).setWidth 64)
      else none
    else none
  | _ => none

theorem arm_division_bytes (buf out : Slice Std.U8) (wide signed rem : Bool)
    (run : aarch64.arithmetic buf wide (.Div signed rem) = ok out) (x y : BitVec 64) :
    armDivPair (out.val.drop buf.val.length) x y =
      some (if wide then alu (.Div signed rem) x y else
        (alu (.Div signed rem) (x.setWidth 32) (y.setWidth 32)).setWidth 64) := by
  cases wide <;> cases signed <;> cases rem
  all_goals
    simp only [aarch64.arithmetic, ite_true, Bool.false_eq_true, ite_false, lift, bind_ok] at run
    try erw [bind_ok] at run
    obtain ⟨⟨mid, last⟩, first, run⟩ := bind_success run
    obtain ⟨tmp, word, eq⟩ := bind_success first
    cases ok_injective eq
    rw [appended_word _ _ _ run, appended_word _ _ _ word, List.append_assoc, List.drop_left]
    simp [BitVec.toLEBytes, armDivPair, alu, arm_divide_result (n := 32) (Or.inl rfl),
      arm_divide_result (n := 64) (Or.inr rfl)]
    rfl

-- DIV and MOD use two instructions. All other arithmetic operations use one.
def armArithmeticBlock (bytes : List Std.U8) (op : Alu) (x y : BitVec 64) : Option (BitVec 64) :=
  match op with
  | .Div .. => armDivPair bytes x y
  | _ => armArithmetic bytes x y

theorem arm64_emit_refines_rfc9669 (buf out : Slice Std.U8) (wide : Bool) (op : Alu)
    (legal : legalArithmetic wide op) (run : aarch64.arithmetic buf wide op = ok out)
    (o : Oracle) (s : State) (dst : Std.U8) (arg : Arg) (live : s.halted = false) :
    arithmeticWriteback s dst (armArithmeticBlock (out.val.drop buf.val.length) op
      (s.regs dst.val) (operand s arg)) = some (EbpfSem.step o s (.Arithmetic wide op dst arg)) := by
  simp only [arithmeticWriteback, EbpfSem.step, live, Bool.false_eq_true, ite_false]
  unfold armArithmeticBlock
  split
  · rw [arm_division_bytes _ _ _ _ _ run]
    rfl
  · rename_i _ different
    unfold legalArithmetic at legal
    split at legal
    · exact False.elim (different _ _ rfl)
    rw [arm_arithmetic_result buf out op wide legal run]
    rfl

end VerifiedBpf
