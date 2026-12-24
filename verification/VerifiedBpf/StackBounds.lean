import VerifiedBpf.CompilerProofs
open CoreModels Aeneas Aeneas.Std RustM llvmbpf_compiler llvmbpf_compiler.core
namespace VerifiedBpf

-- Byte sizes and bases for every accepted memory opcode, including signed loads.
def directAccess (i : Insn) : Option (Std.U8 × Std.I32) :=
  match i.op with
  | 113#uscalar | 145#uscalar => some (i.src, 1#i32)
  | 105#uscalar | 137#uscalar => some (i.src, 2#i32)
  | 97#uscalar | 129#uscalar => some (i.src, 4#i32)
  | 121#uscalar => some (i.src, 8#i32)
  | 114#uscalar | 115#uscalar => some (i.dst, 1#i32)
  | 106#uscalar | 107#uscalar => some (i.dst, 2#i32)
  | 98#uscalar | 99#uscalar | 195#uscalar => some (i.dst, 4#i32)
  | 122#uscalar | 123#uscalar | 219#uscalar => some (i.dst, 8#i32)
  | _ => none

theorem stack_bounds_sound (off : Std.I16) (size : Std.I32)
    (h : stack_bounds off size = ok true) :
    -512 ≤ off.val ∧ off.val + size.val ≤ 0 := by
  unfold stack_bounds at h
  simp only [lift, bind_ok] at h
  split at h
  · obtain ⟨sum, hs, h⟩ := bind_success h
    have upper : sum ≤ 0#i32 := by simpa using h
    have cast : (IScalar.cast .I32 off).val = off.val :=
      IScalar.val_mod_pow_greater_numBits .I32 off (by decide)
    have sum_value := IScalar.add_equiv (IScalar.cast .I32 off) size
    rw [hs] at sum_value
    change IScalar.inBounds .I32 ((IScalar.cast .I32 off).val + size.val) ∧
      sum.val = (IScalar.cast .I32 off).val + size.val ∧ _ at sum_value
    scalar_tac
  · simp at h

theorem direct_stack_access_sound (i : Insn) (size : Std.I32)
    (access : directAccess i = some (10#u8, size))
    (checked : stack_access_ok i = ok true) :
    (size = 1#i32 ∨ size = 2#i32 ∨ size = 4#i32 ∨ size = 8#i32) ∧
    -512 ≤ i.off.val ∧ i.off.val + size.val ≤ 0 := by
  unfold directAccess at access
  unfold stack_access_ok at checked
  split at access
  all_goals
    try simp only [Option.some.injEq, Prod.mk.injEq] at access
    try contradiction
  all_goals
    obtain ⟨base, width⟩ := access
    subst size
    simp only [*, bne_self_eq_false, Bool.false_eq_true, ite_false] at checked
    have bounds := stack_bounds_sound _ _ checked
    exact ⟨by simp, bounds⟩

theorem valid_at_stack_checked {b : Slice Std.U8} {p n : Std.Usize}
    (h : valid_at b p n = ok true) :
    ∃ i, decode b p = ok i ∧ stack_access_ok i = ok true := by
  unfold valid_at at h
  obtain ⟨i, hi, h⟩ := bind_success h
  obtain ⟨v, hv, h⟩ := bind_success h
  cases v
  · simp at h
  obtain ⟨v, hv, h⟩ := bind_success h
  cases v
  · simp at h
  exact ⟨i, hi, hv⟩

-- Every byte, rather than just the starting address, belongs to the frame.
theorem validated_stack_frame_sound (b : Slice Std.U8) (h : valid_prog b = ok true) :
    ∃ n, ∀ p, Boundary b n p → p < n →
      ∀ i size, decode b p = ok i → directAccess i = some (10#u8, size) →
        (size = 1#i32 ∨ size = 2#i32 ∨ size = 4#i32 ∨ size = 8#i32) ∧
        ∀ byte : Int, 0 ≤ byte → byte < size.val →
          0 ≤ 512 + i.off.val + byte ∧ 512 + i.off.val + byte < 512 := by
  obtain ⟨_, n, _, _, _, _, _, valid⟩ := validator_sound b h
  refine ⟨n, ?_⟩
  intro p boundary lt i size dec access
  obtain ⟨j, hj, checked⟩ := valid_at_stack_checked (valid p boundary lt)
  rw [dec] at hj
  have eq := ok_injective hj
  subst j
  obtain ⟨sizes, lo, hi⟩ := direct_stack_access_sound i size access checked
  exact ⟨sizes, by omega⟩
end VerifiedBpf
