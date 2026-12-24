import VerifiedBpf.LlvmIrSem
open Aeneas Aeneas.Std RustM llvmbpf_compiler llvmbpf_compiler.core
namespace VerifiedBpf
open PoisonOr
set_option maxRecDepth 4096
set_option maxHeartbeats 6000000
set_option linter.unusedSimpArgs false

theorem width64 (x : Word) : x.setWidth (64#u8).val = x := by exact BitVec.setWidth_eq x

theorem width32 (x : Word) : x.setWidth (32#u8).val = x.setWidth 32 := by rfl

theorem narrow32 (x : BitVec 32) : (x.setWidth 64).setWidth 32 = x := by
  rw [BitVec.setWidth_setWidth_of_le x (by decide), BitVec.setWidth_eq]

theorem to64 (x : BitVec 32) : x.setWidth (64#u8).val = x.setWidth 64 := by rfl

theorem read_reg (s : State) (d : Std.U8) : operand s (.Reg d) = s.regs d.val := rfl

theorem advance_write (s : State) (r : Reg) (x : Word) (k : Nat) :
    advance (writeReg s r x) k = writeReg (advance s k) r x := rfl

theorem shift_masked {n} (h : n = 32 ∨ n = 64) (f : Nat → BitVec n) (y : BitVec n) :
    llvmShift f (y &&& BitVec.ofNat n (n-1)) = value (f (y &&& BitVec.ofNat n (n-1)).toNat) := by
  have hm : (y &&& BitVec.ofNat n (n-1)).toNat < n := by
    rw [BitVec.toNat_and]
    apply Nat.lt_of_le_of_lt Nat.and_le_right
    rcases h with rfl | rfl <;> decide
  unfold llvmShift
  rw [ite_eq_right (not_le.mpr hm)]

theorem word_ite (p : Prop) [Decidable p] (a b : Word) :
    (if p then a else b).setWidth 32 = if p then a.setWidth 32 else b.setWidth 32 := by split <;> rfl

theorem cast64 (x : Word) : x.setWidth 64 = x := BitVec.setWidth_eq x

theorem width_one : (1#u8).val = 1 := rfl

variable (o : Oracle) (s : State) (d : Std.U8) (x : Arg)

theorem guarded_div_refines {n : Nat} (hw : n = 32 ∨ n = 64)
    (sg rem : Bool) (x y : BitVec n) (k : BitVec n → PoisonOr State) :
    bindInt (llvmDiv sg rem x
      (if (if sg then y == 0 || (x == minInt n && y == -1) else y == 0) then 1 else y))
      (fun z => k (if y == 0 then (if rem then x else 0) else z.setWidth n)) =
      k (ebpfDiv sg rem x y) := by
  rcases hw with rfl | rfl <;> cases sg <;> cases rem <;>
    by_cases hz : y = 0 <;>
    simp_all [llvmDiv, bindInt, ebpfDiv, quotient, narrow32, cast64] <;>
    by_cases lo : x = minInt _ <;> by_cases neg : y = -1 <;> simp_all [bindInt, narrow32, cast64]

theorem guard_prefix (o : Oracle) (k : Cont) (w : Std.U8) (v : V) :
    runOp o (.Compare .C .Eq w .B .Zero)
      (runOp o (.Compare .D .Eq w .A v)
      (runOp o (.Compare .E .Eq w .B .Minus)
      (runOp o (.Binary .F .And 1#u8 .D .E)
      (runOp o (.Binary .G .Or 1#u8 .C .F) k)))) = fun m =>
    let zero := (m.get .B).setWidth w.val == (0 : Word).setWidth w.val
    let lo := (m.get .A).setWidth w.val == (m.get v).setWidth w.val
    let neg := (m.get .B).setWidth w.val == (-1 : Word).setWidth w.val
    k (((((m.test .C zero).test .D lo).test .E neg).test .F (lo && neg)).test .G (zero || (lo && neg))) := by
  funext m
  simp (config := {decide := true}) only [runOp, Machine.test, Machine.get, compareWords, ite_true, ite_false]

theorem division_refines (h : s.halted = false) (wide sg rem : Bool) :
    evalLower o s (.Arithmetic wide (.Div sg rem) d x) =
      ok (value (EbpfSem.step o s (.Arithmetic wide (.Div sg rem) d x))) := by
  have g32 := guarded_div_refines (n := 32) (by decide) sg rem
    ((s.regs d.val).setWidth 32) ((operand s x).setWidth 32)
    (fun z => value (writeReg (advance s) d.val (z.setWidth 64)))
  have g64 := guarded_div_refines (n := 64) (by decide) sg rem (s.regs d.val) (operand s x)
    (fun z => value (writeReg (advance s) d.val z))
  cases wide <;> cases sg <;> cases rem
  all_goals simp (config := {decide := true}) only [evalLower, lower_insn, inputs, calculation, result, table, bind_ok, ite_true, ite_false, Bool.false_eq_true]
  all_goals apply congrArg ok
  all_goals simp only [evalPlan,h,Bool.false_eq_true,ite_false,flatten,Array.make_val,List.cons_append,List.nil_append,List.foldr_cons]
  all_goals try simp only [guard_prefix]
  all_goals simp (config := {decide := true}) only [List.foldr_cons,
    List.foldr_nil, runOp, Machine.put, Machine.test, Machine.get, compareWords, llvmBranch, atomicIR, llvmBinary, width64, width32, narrow32, cast64, advance_write, width_one, read_reg,
     h, EbpfSem.step, alu, Bool.false_eq_true, ite_false, ite_true, BitVec.setWidth_eq,
    BitVec.setWidth_setWidth_of_le, le_refl]
  all_goals
    try simp only [word_ite, narrow32, cast64, to64]
    simp only [Bool.false_eq_true, ite_false, ite_true, cast64] at g32 g64
    first | exact g32 | exact g64

theorem narrow_twice {n : Nat} (h : n ≤ 64) (k : Nat) (x : BitVec n) :
    ((x.setWidth k).setWidth 64).setWidth k = x.setWidth k := by
  by_cases l : k ≤ 64
  · rw [BitVec.setWidth_setWidth_of_le _ l, BitVec.setWidth_eq]
  · rw [BitVec.setWidth_setWidth_of_le _ (by omega : 64 ≤ k)]
    exact BitVec.setWidth_setWidth (by omega)

theorem arithmetic_refinement (h : s.halted = false) (wide : Bool) (op : Alu) :
    evalLower o s (.Arithmetic wide op d x) =
      ok (value (EbpfSem.step o s (.Arithmetic wide op d x))) := by
  cases op
  case Div sg rem => exact division_refines o s d x h wide sg rem
  all_goals cases wide
  all_goals simp (config := {decide := true}) only [evalLower, lower_insn, inputs, calculation, result, table, bind_ok, ite_true, ite_false, Bool.false_eq_true]
  all_goals apply congrArg ok
  all_goals simp (config := {decide := true}) only [evalPlan, flatten, Array.make_val, List.cons_append, List.nil_append, List.foldr_cons,
    List.foldr_nil, runOp, Machine.put, Machine.test, Machine.get, compareWords, llvmBranch, width64, width32, narrow32, cast64, advance_write, width_one, narrow_twice (n:=32) (by decide), narrow_twice (n:=64) (by decide), llvmBinary,
    bindInt, h, EbpfSem.step, alu, Bool.false_eq_true, ite_false, ite_true, BitVec.setWidth_eq, read_reg,
    BitVec.setWidth_setWidth_of_le, le_refl, BitVec.setWidth_zero, low, address]
  all_goals first
    | erw [BitVec.zero_sub]
    | erw [BitVec.zero_add]
    | erw [shift_masked (n:=32) (by decide)]
    | erw [shift_masked (n:=64) (by decide)]
    | rfl

end VerifiedBpf
