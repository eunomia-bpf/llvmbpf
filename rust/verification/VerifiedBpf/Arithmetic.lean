import VerifiedBpf.LlvmIrSem
namespace VerifiedBpf
open PoisonOr

theorem guarded_div_refines {n : Nat} (h : n = 32 ∨ n = 64)
    (sg rem : Bool) (x y : BitVec n) :
    guardedDiv sg rem x y = value (ebpfDiv sg rem x y) := by
  rcases h with rfl | rfl <;> cases sg <;> cases rem <;>
    by_cases z : y = 0 <;>
    simp_all [guardedDiv, llvmDiv, ebpfDiv, quotient] <;>
    by_cases b : x = minInt _ <;> by_cases c : y = -1 <;> simp_all

theorem arithmetic_refinement {n : Nat} (h : n = 32 ∨ n = 64)
    (op : Arithmetic) (x y : BitVec n) :
    lowered op x y = value (alu op x y) := by
  cases op <;> try rfl
  · exact guarded_div_refines h _ _ _ _
  · have hm : (y &&& BitVec.ofNat n (n-1)).toNat < n := by
      rw [BitVec.toNat_and]
      apply Nat.lt_of_le_of_lt Nat.and_le_right
      rcases h with rfl | rfl <;> decide
    unfold lowered alu
    simp only [llvmShift]
    split <;> first | rfl | omega

theorem alu_step_refinement (s : State) (i : AluInsn) :
    llvmAluStep s i = value (aluStep s i) := by
  cases hw : i.wide <;>
    simp [llvmAluStep, aluStep, hw, arithmetic_refinement (n := 32) (by decide),
      arithmetic_refinement (n := 64) (by decide), finish]

def ebpfSteps (p : Nat → AluInsn) (s : State) : Nat → State
  | 0 => s
  | n+1 => ebpfSteps p (aluStep s (p s.pc)) n

def llvmSteps (p : Nat → AluInsn) (s : State) : Nat → PoisonOr State
  | 0 => value s
  | n+1 => match llvmAluStep s (p s.pc) with
    | value t => llvmSteps p t n
    | _ => ub

theorem alu_trace_refinement (p : Nat → AluInsn) (s : State) (n : Nat) :
    llvmSteps p s n = value (ebpfSteps p s n) := by
  induction n generalizing s with
  | zero => rfl
  | succ n ih => simp [llvmSteps, ebpfSteps, alu_step_refinement, ih]
end VerifiedBpf
