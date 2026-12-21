import VerifiedBpf.NativeValidatorProofs

open CoreModels Aeneas Aeneas.Std RustM llvmbpf_compiler_core
namespace VerifiedBpf

set_option maxHeartbeats 4000000
set_option maxRecDepth 4096

-- Integer result rules from jyh/x86lean, Apache-2.0.
namespace NativeX86
inductive Size where
  | b | w | d | q

abbrev Val := BitVec 64

namespace Size

/-- The all-ones mask of this width, as a 64-bit value. -/
def mask : Size → Val
  | .b => 0xFF
  | .w => 0xFFFF
  | .d => 0xFFFFFFFF
  | .q => 0xFFFFFFFFFFFFFFFF

end Size

namespace Value
def trunc (sz : Size) (v : Val) : Val := v &&& sz.mask
end Value

def addResult (sz : Size) (a b : Val) : Val := Value.trunc sz (a + b)
def subResult (sz : Size) (a b : Val) : Val := Value.trunc sz (a - b)

end NativeX86

theorem x86_emit_passes_native_validator (source image : Slice Std.U8)
    (h : native.compile_native_x86_64 source = ok (some image)) :
    ∃ code, Payload image code ∧ llvmbpf_runtime_core.validator.verify_native
      1#u32 code 0#usize = ok true :=
  (compiled_checked source 1#u32 image h).2

theorem x86_add_encoding (buf out : Slice Std.U8)
    (run : x86_64.arithmetic buf true .Add = ok out) :
    out.val = buf.val ++ [72#u8, 1#u8, 200#u8] := by
  simp only [x86_64.arithmetic, x86_64.width, ite_true] at run
  obtain ⟨more, push, run⟩ := bind_success run
  erw [bind_ok] at run
  rw [push_bytes _ _ _ _ run, push_value push]
  simp

theorem x86_add_result (x y : BitVec 64) :
    NativeX86.addResult .q x y = alu .Add x y := by
  change (x + y) &&& BitVec.allOnes 64 = x + y
  exact BitVec.and_allOnes

-- Decode the arithmetic operation after operand loads. The surrounding
-- register-file loads, stores and PC advance are represented at BPF level.
def x86AddStep (bytes : List Std.U8) (s : State) (dst : Std.U8) (arg : Arg) :
    Option State :=
  if bytes = [72#u8, 1#u8, 200#u8] then
    let x := s.regs dst.val
    let y := operand s arg
    some (writeReg (advance s) dst.val ((NativeX86.addResult .q) x y))
  else none

theorem x86_add_refines_rfc9669 (buf out : Slice Std.U8)
    (run : x86_64.arithmetic buf true .Add = ok out)
    (o : Oracle) (s : State) (dst : Std.U8) (arg : Arg) (live : s.halted = false) :
    x86AddStep (out.val.drop buf.val.length) s dst arg =
      some (EbpfSem.step o s (.Arithmetic true .Add dst arg)) := by
  rw [x86_add_encoding buf out run]
  simp [x86AddStep, EbpfSem.step, live, x86_add_result]

def x86Math {n : Nat} (x y : BitVec n) (insn : List Nat) : Option (BitVec n) :=
  let count := (y &&& BitVec.ofNat n (n - 1)).toNat
  match insn with
  | [0x01, 0xc8] => some (x + y)
  | [0x29, 0xc8] => some (x - y)
  | [0x0f, 0xaf, 0xc1] => some (x * y)
  | [0x09, 0xc8] => some (x ||| y)
  | [0x21, 0xc8] => some (x &&& y)
  | [0x31, 0xc8] => some (x ^^^ y)
  | [0xd3, 0xe0] => some (x <<< count)
  | [0xd3, 0xe8] => some (x >>> count)
  | [0xd3, 0xf8] => some (x.sshiftRight count)
  | [0xf7, 0xd8] => some (-x)
  | [0x89, 0xc8] => some y
  | [0x0f, 0xbe, 0xc1] => some ((y.setWidth 8).signExtend n)
  | [0x0f, 0xbf, 0xc1] => some ((y.setWidth 16).signExtend n)
  | [0x63, 0xc1] => some ((y.setWidth 32).signExtend n)
  | _ => none

def x86Arithmetic (bytes : List Std.U8) (x y : BitVec 64) : Option (BitVec 64) :=
  match bytes.map UScalar.val with
  | 0x48 :: rest => x86Math x y rest
  | insn => (x86Math (x.setWidth 32) (y.setWidth 32) insn).map (BitVec.setWidth 64)

theorem x86_arithmetic_result (buf out : Slice Std.U8) (op : Alu) (wide : Bool)
    (allowed : directArithmetic wide op) (run : x86_64.arithmetic buf wide op = ok out)
    (x y : BitVec 64) :
    x86Arithmetic (out.val.drop buf.val.length) x y =
      some (if wide then alu op x y else (alu op (x.setWidth 32) (y.setWidth 32)).setWidth 64) := by
  cases wide <;> cases op <;> simp [directArithmetic] at allowed
  all_goals
    rcases allowed with rfl | rfl | rfl
  all_goals
    simp only [x86_64.arithmetic] at run
    obtain ⟨mid, prefixRun, run⟩ := bind_success run
    try split at run
  all_goals
    simp_all (config := {decide := true}) only
  all_goals
    erw [bind_ok] at run
    rw [push_bytes _ _ _ _ run]
    simp only [x86_64.width, Bool.false_eq_true, ite_false, ite_true] at prefixRun
    first
    | rw [← ok_injective prefixRun, List.drop_left]; rfl
    | rw [push_value prefixRun, List.append_assoc, List.drop_left]; rfl

-- A zero comparison bypasses division entirely. The signed path compares
-- against -1 before sign-extending the dividend and executing IDIV.
def x86Divide {n} (signed rem : Bool) (x y : BitVec n) : Option (BitVec n) :=
  if y = 0 then some (if rem then x else 0)
  else if signed && y == -1 then some (if rem then 0 else -x)
  else if signed then
    if x == minInt n && y == -1 then none
    else some (if rem then x.srem y else x.sdiv y)
  else some (if rem then x % y else x / y)

theorem x86_divide_result {n} (width : n = 32 ∨ n = 64)
    (signed rem : Bool) (x y : BitVec n) :
    x86Divide signed rem x y = some (ebpfDiv signed rem x y) := by
  have negQ : x.sdiv (-1) = -x := by
    have h : (1 : BitVec n) ≠ BitVec.intMin n := by rcases width with rfl | rfl <;> decide
    rw [BitVec.sdiv_neg h]
    exact congrArg Neg.neg (BitVec.sdiv_one (x := x))
  have negR : x.srem (-1) = 0 := by
    have top : (-1 : BitVec n).msb = true := by rcases width with rfl | rfl <;> decide
    rw [BitVec.srem_eq, top]
    cases x.msb <;> simp
  have wrap : -(minInt n) = minInt n := by rcases width with rfl | rfl <;> decide
  cases signed <;> cases rem <;> by_cases zero : y = 0 <;> by_cases neg : y = -1 <;>
    by_cases bottom : x = minInt n <;>
    simp_all [x86Divide, ebpfDiv, quotient]

-- Distances are measured to the ends of the guarded paths. All instructions
-- below use RAX as dividend, RCX as divisor and RDX for the high half.
def divSequence (wide signed rem : Bool) : List Nat :=
  let rex := if wide then [0x48] else []
  let result := if rem then rex ++ [0x89, 0xd0] else []
  let ordinary := (if signed then rex ++ [0x99] else [0x31, 0xd2]) ++
    rex ++ [0xf7, if signed then 0xf9 else 0xf1] ++ result
  let negate := rex ++ (if rem then [0x31, 0xc0] else [0xf7, 0xd8]) ++ [0xeb, ordinary.length]
  let nonzero := (if signed then
    rex ++ [0x83, 0xf9, 0xff, 0x75, negate.length] ++ negate else []) ++ ordinary
  let zero := (if rem then (if wide then [] else [0x89, 0xc0]) else [0x31, 0xc0]) ++
    [0xeb, nonzero.length]
  rex ++ [0x85, 0xc9, 0x75, zero.length] ++ zero ++ nonzero

theorem x86_division_bytes (buf out : Slice Std.U8) (wide signed rem : Bool)
    (run : x86_64.arithmetic buf wide (.Div signed rem) = ok out) :
    (out.val.drop buf.val.length).map UScalar.val = divSequence wide signed rem := by
  cases wide <;> cases signed <;> cases rem
  all_goals
    simp only [x86_64.arithmetic, x86_64.division, x86_64.width, Bool.false_eq_true,
      ite_true, ite_false, Aeneas.Std.bind_assoc, bind_ok] at run
    repeat' first
      | erw [bind_ok] at run
      | (obtain ⟨next, written, run⟩ := bind_success run
         first
         | have step := push_value written
         | have step := push_bytes _ _ _ _ written)
    first
    | rw [← ok_injective run]
    | rw [push_bytes _ _ _ _ run]
    simp only [*, List.append_assoc, List.drop_left]
    rfl

def x86ArithmeticBlock (bytes : List Std.U8) (wide : Bool) (op : Alu)
    (x y : BitVec 64) : Option (BitVec 64) :=
  match op with
  | .Div signed rem =>
    if bytes.map UScalar.val = divSequence wide signed rem then
      if wide then x86Divide signed rem x y
      else (x86Divide signed rem (x.setWidth 32) (y.setWidth 32)).map (BitVec.setWidth 64)
    else none
  | _ => x86Arithmetic bytes x y

-- This step starts with the two operands in the scratch registers. It covers
-- the arithmetic fragment only. Loading and spilling slots are separate.
theorem x86_emit_refines_rfc9669 (buf out : Slice Std.U8) (wide : Bool) (op : Alu)
    (legal : legalArithmetic wide op) (run : x86_64.arithmetic buf wide op = ok out)
    (o : Oracle) (s : State) (dst : Std.U8) (arg : Arg) (live : s.halted = false) :
    arithmeticWriteback s dst (x86ArithmeticBlock (out.val.drop buf.val.length) wide op
      (s.regs dst.val) (operand s arg)) = some (EbpfSem.step o s (.Arithmetic wide op dst arg)) := by
  simp only [arithmeticWriteback, EbpfSem.step, live, Bool.false_eq_true, ite_false]
  unfold x86ArithmeticBlock
  split
  · rename_i signed rem
    rw [x86_division_bytes _ _ _ _ _ run, ite_eq_left rfl]
    cases wide <;> simp [alu, x86_divide_result (n := 32) (Or.inl rfl),
      x86_divide_result (n := 64) (Or.inr rfl)]
  · rename_i _ different
    unfold legalArithmetic at legal
    split at legal
    · exact False.elim (different _ _ rfl)
    rw [x86_arithmetic_result buf out op wide legal run]
    rfl

end VerifiedBpf
