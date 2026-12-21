import VerifiedBpf.Arithmetic
namespace VerifiedBpf
open PoisonOr

theorem branch_value (c : Bool) (s : State) (t : Nat) :
    compareBranch c s t = value (if c then {s with pc := t} else advance s) := by
  cases c <;> rfl

theorem block_step_refinement (o : Oracle) (s : State) (i : Instruction)
    (safe : s.halted = false → permitted o s i = true) :
    blockStep o s i = value (smallStep o s i) := by
  cases h : s.halted
  · have ok := safe h
    have stop : ¬s.halted = true := by simp [h]
    have allow : ¬(!permitted o s i) = true := by simp [ok]
    simp only [blockStep, smallStep, stop, allow]
    cases i <;> simp only [alu_step_refinement, branch_value, atomicStep, extendWord, advance, h, Bool.false_eq_true, ite_false]
    all_goals try rfl
    · rename_i d k
      cases o.slot k <;> rfl
    · rename_i k
      cases o.helper k s.regs s.mem <;> rfl
  · simp [blockStep, smallStep, h]

def safeTrace (o : Oracle) (p : Nat → Instruction) (s : State) : Nat → Prop
  | 0 => True
  | n+1 => (s.halted = false → permitted o s (p s.pc) = true) ∧
      safeTrace o p (smallStep o s (p s.pc)) n

theorem block_trace_refinement (o : Oracle) (p : Nat → Instruction) (s : State) (n : Nat)
    (safe : safeTrace o p s n) :
    blockSteps o p s n = value (ebpf_steps o p s n) := by
  induction n generalizing s with
  | zero => rfl
  | succ n ih =>
    obtain ⟨hs, rest⟩ := safe
    simp only [blockSteps, ebpf_steps, block_step_refinement o s _ hs]
    exact ih _ rest

theorem invalid_read_ub (o : Oracle) (s : State) (d : Reg) (w : Width)
    (run : s.halted = false) (null : o.access s 0 w.bytes false = false) :
    blockStep o s (.load (fun _ => 0) d w false) = ub := by
  simp only [blockStep, permitted, run, null]
  rfl
end VerifiedBpf
