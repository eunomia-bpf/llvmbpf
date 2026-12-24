import VerifiedBpf.Arithmetic
open Aeneas Aeneas.Std RustM llvmbpf_compiler llvmbpf_compiler.core
namespace VerifiedBpf
open PoisonOr
set_option maxRecDepth 4096
set_option maxHeartbeats 6000000
set_option linter.unusedSimpArgs false

variable (o : Oracle) (s : State) (d : Std.U8) (x : Arg)

local macro "unpack_plan" "[" hs:Lean.Parser.Tactic.simpLemma,* "]" : tactic =>
  `(tactic| simp (config := {decide := true}) only [evalLower, lower_insn, inputs,
    calculation, result, table, bind_ok, ite_true, ite_false, Bool.false_eq_true, $hs,*])

local macro "execute_ops" "[" hs:Lean.Parser.Tactic.simpLemma,* "]" : tactic =>
  `(tactic| simp (config := {decide := true}) only [evalPlan, flatten, Array.make_val,
    List.cons_append, List.nil_append, List.foldr_cons, List.foldr_nil, runOp, Machine.put,
    Machine.test, Machine.get, compareWords, llvmBranch, atomicIR, llvmBinary, bindInt,
    EbpfSem.step, Bool.false_eq_true, ite_false, ite_true, BitVec.setWidth_eq, read_reg,
    BitVec.setWidth_setWidth_of_le, le_refl, BitVec.setWidth_zero, low, address, $hs,*])

theorem atomic_refines (h : s.halted = false) (wide fetch : Bool) (op : Rmw) (k : Std.I16) (r : Std.U8) (safe : permitted o s (.Atomic d k wide r op fetch)) :
    evalLower o s (.Atomic d k wide r op fetch) = ok (value (EbpfSem.step o s (.Atomic d k wide r op fetch))) := by
  cases wide <;> cases op <;> cases fetch
  all_goals unpack_plan []
  all_goals erw [bind_ok]
  all_goals execute_ops [h]
  all_goals
    obtain ⟨align,access⟩ := safe
    simp only [address] at align access
    simp only [width64, width32, narrow32, cast64, beq_iff_eq]
    erw [ite_eq_left align, ite_eq_left access]
    rfl

theorem branch_refines (h : s.halted = false) (wide : Bool) (p : Pred) (t : Std.Usize) :
    evalLower o s (.Branch wide p d x t) = ok (value (EbpfSem.step o s (.Branch wide p d x t))) := by
  cases wide <;> cases p <;> unpack_plan []
  all_goals erw [bind_ok]
  all_goals execute_ops [h]
  all_goals
    split <;> rename_i c
    · erw [ite_eq_left c]
    · erw [ite_eq_right c]
      simp [advance,h]

theorem extracted_lower_step_refines (i : Bpf) (h : s.halted = false)
    (safe : permitted o s i) :
    evalLower o s i = ok (value (EbpfSem.step o s i)) := by
  cases i with
  | Arithmetic w op r a => exact arithmetic_refinement o s r a h w op
  | Branch w p r a t => exact branch_refines o s r a h w p t
  | Atomic r k w src op f => exact atomic_refines o s r h w f op k src safe
  | Endian d w swap =>
    by_cases hw : w = 64#u8 <;> cases swap
    all_goals unpack_plan [hw]
    all_goals execute_ops [h, width64, cast64, narrow_twice (n:=64) (by decide)]
    all_goals rfl
  | Load d r k w sign =>
    change o.access s (address s r k) (w.val/8) false = true at safe
    unfold address at safe
    by_cases hw : w = 64#u8 <;> cases sign
    all_goals try rw [hw] at safe
    all_goals unpack_plan [hw]
    all_goals execute_ops [h, safe, hw, width64, cast64, BitVec.signExtend_eq]
    all_goals try erw [BitVec.signExtend_eq]
    all_goals rfl
  | Store r k w x =>
    change o.access s (address s r k) (w.val/8) true = true at safe
    unfold address at safe
    by_cases hw : w = 64#u8
    all_goals try rw [hw] at safe
    all_goals unpack_plan [hw]
    all_goals execute_ops [h, safe, hw, width64, cast64]
    all_goals rfl
  | Slot d k =>
    unpack_plan []
    execute_ops [h]
    cases o.env <;> cases o.slots <;> cases decide (k.val < o.slotCount) <;> rfl
  | Helper k =>
    unpack_plan []
    execute_ops [h]
    cases o.env <;> cases o.helpers <;> cases decide (k.val < o.helperCount) <;> cases o.present k.val <;> rfl
  | Jump t =>
    simp (config := {decide := true}) only [evalLower, lower_insn, bind_ok, evalPlan, flatten,
      Array.make_val, List.foldr_cons, runOp, h, EbpfSem.step, Bool.false_eq_true, ite_false]
  | _ =>
    unpack_plan []
    execute_ops [h]
    rfl

theorem extracted_lower_ub_free (i : Bpf) (h : s.halted = false)
    (safe : permitted o s i) :
    ∃ plan t, lower_insn i = ok plan ∧ evalPlan o s plan = value t ∧
      evalPlan o s plan ≠ ub ∧ evalPlan o s plan ≠ poison := by
  have eq := extracted_lower_step_refines o s i h safe
  unfold evalLower at eq
  obtain ⟨p,hp,ev⟩ := bind_success eq
  apply ok_injective at ev
  exact ⟨p, _, hp, ev, by simp [ev], by simp [ev]⟩

-- The local call suspends the caller. Its extracted continuation must store
-- the returned word in r0 and resume at the following instruction.
theorem local_resume (target : Std.Usize) (v : Word) :
    (do
      let p ← lower_insn (.Local target)
      ok (((flatten p).drop 10).foldr (runOp o) (fun _ => ub) (Machine.put {s} .Q v))) =
      ok (value (writeReg (advance s) 0 v)) := by
  simp (config := {decide := true}) only [lower_insn, bind_ok, flatten, Array.make_val,
    List.drop_succ_cons, List.drop_zero, List.foldr_cons, runOp, Machine.get, Machine.put, ite_true]
  rfl

theorem invalid_read_ub (r : Std.U8) (h : s.halted = false)
    (null : s.regs r.val = 0) (deny : o.access s 0 8 false = false) :
    evalLower o s (.Load d r 0#i16 64#u8 false) = ok ub := by
  unpack_plan []
  execute_ops [h]
  rw [null]
  change ok (if o.access s 0 8 false then _ else ub) = ok ub
  rw [deny]
  rfl
-- Fetch from the very sequence traversed by print_ir, including dense slot IDs.
def fetch (m : llvmbpf_compiler.core.Module) (pc : Nat) : Option Bpf :=
  ((m.ops.val.find? (fun e => e.1.val == pc))).map Prod.snd

def safeTrace (o : Oracle) (m : llvmbpf_compiler.core.Module) (s : State) : Nat → Prop
  | 0 => True
  | n+1 => s.halted = false → ∃ i, fetch m s.pc = some i ∧ permitted o s i ∧
      safeTrace o m (EbpfSem.step o s i) n

def ebpfSteps (o : Oracle) (m : llvmbpf_compiler.core.Module) (s : State) : Nat → State
  | 0 => s
  | n+1 => if s.halted then s else
    match fetch m s.pc with
    | none => s
    | some i => ebpfSteps o m (EbpfSem.step o s i) n

def irSteps (o : Oracle) (m : llvmbpf_compiler.core.Module) (s : State) :
    Nat → RustM (PoisonOr State)
  | 0 => ok (value s)
  | n+1 => if s.halted then ok (value s) else
    match fetch m s.pc with
    | none => ok ub
    | some i => do
      let outcome ← evalLower o s i
      match outcome with
      | value t => irSteps o m t n
      | poison => ok poison
      | ub => ok ub

theorem plan_trace (m : llvmbpf_compiler.core.Module) (n : Nat)
    (safe : safeTrace o m s n) :
    irSteps o m s n = ok (value (ebpfSteps o m s n)) := by
  induction n generalizing s with
  | zero => rfl
  | succ n ih =>
    cases h : s.halted
    · obtain ⟨i, hi, hp, rest⟩ := safe h
      simp only [irSteps, ebpfSteps, h, Bool.false_eq_true, ite_false, hi,
        extracted_lower_step_refines o s i h hp, bind_ok]
      exact ih _ rest
    · simp [irSteps, ebpfSteps, h]

open CoreModels.core.option.Option in
def runProgram (o : Oracle) (b : Slice Std.U8) (s : State) (n : Nat) :
    RustM (PoisonOr State) := do
  let decoded ← decode_program b
  match decoded with
  | some m => irSteps o m s n
  | none => ok ub

open CoreModels.core.option.Option in
theorem extracted_lower_trace_refines (b : Slice Std.U8) (m : llvmbpf_compiler.core.Module)
    (decoded : decode_program b = ok (Some m)) (n : Nat) (safe : safeTrace o m s n) :
    valid_prog b = ok true ∧ runProgram o b s n = ok (value (ebpfSteps o m s n)) := by
  constructor
  · unfold decode_program at decoded
    obtain ⟨v,hv,rest⟩ := bind_success decoded
    cases v
    · simp [Some, None] at rest
    · exact hv
  · simp only [runProgram, decoded, bind_ok, Some]
    exact plan_trace o s m n safe

end VerifiedBpf
