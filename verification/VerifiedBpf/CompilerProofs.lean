import LlvmbpfCompiler.Extraction
open CoreModels Aeneas Aeneas.Std RustM llvmbpf_compiler llvmbpf_compiler.core
namespace VerifiedBpf

theorem bind_success {α β : Type} {x : RustM α} {f : α → RustM β} {z : β}
    (h : (x >>= f) = ok z) : ∃ y, x = ok y ∧ f y = ok z := by
  cases x <;> simp_all

theorem registers_sound (d s : Std.U8) (wd ws : Bool)
    (h : registers d s wd ws = ok true) :
    d ≤ 10#u8 ∧ s ≤ 10#u8 ∧ (wd → d ≠ 10#u8) ∧ (ws → s ≠ 10#u8) := by
  unfold registers at h
  split_ifs at h <;> simp_all

theorem target_sound (t : Std.I64) (n : Std.Usize)
    (h : target_ok t n = ok true) :
    t ≥ 0#i64 ∧ t < UScalar.hcast .I64 n := by
  unfold target_ok at h
  split at h <;> simp_all [lift]
theorem loop_true (b : Slice Std.U8) (n : Std.Usize) (flag : Bool) (p : Std.Usize)
    (h : valid_prog_loop b n flag p = ok true) : flag = true := by
  cases flag
  · unfold valid_prog_loop at h
    rw [loop.eq_def] at h
    simp [valid_prog_loop.body] at h
  · rfl

def nextPc (b : Slice Std.U8) (p : Std.Usize) : RustM Std.Usize := do
  let offset ← p * 8#usize
  let op ← Slice.index_usize b offset
  let step ← if op = 24#u8 then ok 2#usize else ok 1#usize
  p + step

inductive Boundary (b : Slice Std.U8) (n : Std.Usize) : Std.Usize → Prop where
  | start : Boundary b n 0#usize
  | next {p q} : Boundary b n p → p < n → nextPc b p = ok q → Boundary b n q

theorem loop_step {b : Slice Std.U8} {n p : Std.Usize} (lt : p < n)
    (h : valid_prog_loop b n true p = ok true) :
    valid_at b p n = ok true ∧ ∃ q, nextPc b p = ok q ∧ valid_prog_loop b n true q = ok true := by
  unfold valid_prog_loop at h
  rw [loop.eq_def] at h
  obtain ⟨result, hb, hr⟩ := bind_success h
  simp only [valid_prog_loop.body, lt, ite_true] at hb
  obtain ⟨flag, hf, hb⟩ := bind_success hb
  obtain ⟨ix, hi, hb⟩ := bind_success hb
  obtain ⟨op, ho, hb⟩ := bind_success hb
  obtain ⟨step, hs, hb⟩ := bind_success hb
  obtain ⟨q, hq, hb⟩ := bind_success hb
  apply ok_injective at hb
  subst result
  change valid_prog_loop b n flag q = ok true at hr
  have := loop_true b n flag q hr
  subst flag
  refine ⟨hf, q, ?_, hr⟩
  simp only [nextPc, hi, ho, hs, hq, bind_ok]

theorem validator_sound (b : Slice Std.U8) (h : valid_prog b = ok true) :
    ∃ len n, core.slice.Slice.len b = ok len ∧ (len / 8#usize : RustM _) = ok n ∧
    len &&& 7#usize = 0#usize ∧ n > 0#usize ∧ n ≤ 1000000#usize ∧
    ∀ p, Boundary b n p → p < n → valid_at b p n = ok true := by
  unfold valid_prog at h
  obtain ⟨len, hl, h⟩ := bind_success h
  obtain ⟨n, hn, h⟩ := bind_success h
  simp only [lift, bind_ok] at h
  obtain ⟨flag, hf, h⟩ := bind_success h
  have := loop_true b n flag 0#usize h
  subst flag
  have bounds : len &&& 7#usize = 0#usize ∧ n > 0#usize ∧ n ≤ 1000000#usize := by
    split_ifs at hf <;> simp_all
  refine ⟨len, n, hl, hn, bounds.1, bounds.2.1, bounds.2.2, ?_⟩
  intro p hp lt
  apply (loop_step lt _).1
  clear lt
  induction hp with
  | start => exact h
  | next _ hlt hnext ih =>
    obtain ⟨q, hq, hloop⟩ := (loop_step hlt ih).2
    rw [hnext] at hq
    apply ok_injective at hq
    subst q
    exact hloop

set_option maxHeartbeats 1000000 in
theorem instruction_registers (i : Insn) (h : valid i = ok true) :
    ∃ wd ws, writes_dst i.op = ok wd ∧ writes_src i = ok ws ∧
    i.dst ≤ 10#u8 ∧ i.src ≤ 10#u8 ∧ (wd → i.dst ≠ 10#u8) ∧ (ws → i.src ≠ 10#u8) := by
  unfold valid at h
  obtain ⟨_, _, h⟩ := bind_success h
  obtain ⟨_, _, h⟩ := bind_success h
  obtain ⟨_, _, h⟩ := bind_success h
  obtain ⟨wd, hd, h⟩ := bind_success h
  obtain ⟨ws, hs, h⟩ := bind_success h
  obtain ⟨passed, hr, h⟩ := bind_success h
  cases passed
  · change ok false = ok true at h
    simp at h
  exact ⟨wd, ws, hd, hs, registers_sound _ _ _ _ hr⟩

set_option maxHeartbeats 1500000 in
theorem valid_at_sound {b : Slice Std.U8} {p n : Std.Usize}
    (h : valid_at b p n = ok true) :
    ∃ i, decode b p = ok i ∧ valid i = ok true ∧
      (i.op = 24#u8 → ∃ q r hi, (p + 2#usize : RustM _) = ok q ∧ q < n ∧
        (p + 1#usize : RustM _) = ok r ∧ decode b r = ok hi ∧
        hi.op = 0#u8 ∧ hi.dst = 0#u8 ∧ hi.src = 0#u8 ∧ hi.off = 0#i16) := by
  unfold valid_at at h
  obtain ⟨i, hi, h⟩ := bind_success h
  obtain ⟨v, hv, h⟩ := bind_success h
  cases v
  · simp at h
  obtain ⟨stack, hstack, h⟩ := bind_success h
  cases stack
  · simp at h
  refine ⟨i, hi, hv, ?_⟩
  intro op
  simp only [op, ite_true] at h
  obtain ⟨q, hq, h⟩ := bind_success h
  split at h
  · simp at h
  obtain ⟨r, hr, h⟩ := bind_success h
  obtain ⟨upper, hu, h⟩ := bind_success h
  refine ⟨q, r, upper, hq, by exact lt_of_not_ge (by assumption), hr, hu, ?_⟩
  clear * - h
  split_ifs at h <;> simp_all
set_option maxHeartbeats 1500000 in
theorem control_flow_sound {b : Slice Std.U8} {p n : Std.Usize} {i : Insn}
    (h : valid_at b p n = ok true) (dec : decode b p = ok i)
    (cls : i.op &&& 7#u8 = 5#u8 ∨ i.op &&& 7#u8 = 6#u8)
    (normal : i.op ≠ 24#u8) (jump : i.op ≠ 149#u8)
    (external : i.op = 133#u8 → i.src ≠ 0#u8) :
    ∃ t off opcode, target i p = ok t ∧ t ≥ 0#i64 ∧ t < UScalar.hcast .I64 n ∧
      (IScalar.hcast .Usize t * 8#usize : RustM _) = ok off ∧
      Slice.index_usize b off = ok opcode ∧ opcode ≠ 0#u8 := by
  obtain ⟨j, hj, hv, _⟩ := valid_at_sound h
  rw [dec] at hj
  have := ok_injective hj
  subst j
  have stack : stack_access_ok i = ok true := by
    unfold valid_at at h
    simp only [dec, hv, bind_ok, ite_true] at h
    obtain ⟨v, hv, h⟩ := bind_success h
    cases v
    · simp at h
    exact hv
  have exit : (i.op != 149#u8) = true := by simpa using jump
  simp only [valid_at, dec, hv, stack, bind_ok, ite_true, normal, ite_false, lift, exit] at h
  rcases cls with h5 | h6 <;> simp only [*, show (6#u8 : Std.U8) ≠ 5#u8 by decide, ite_true, ite_false] at h
  all_goals split at h
  all_goals
    try
      rename_i call
      simp only [external call, ite_false] at h
    obtain ⟨t, ht, h⟩ := bind_success h
    obtain ⟨v, hv, h⟩ := bind_success h
    cases v
    · simp at h
    simp only [ite_true] at h
    obtain ⟨off, hoff, h⟩ := bind_success h
    obtain ⟨op, hop, h⟩ := bind_success h
    obtain ⟨lo,hi⟩ := target_sound _ _ hv
    refine ⟨t, off, op, ht, lo, hi, hoff, hop, ?_⟩
    intro hz
    simp [hz] at h
end VerifiedBpf
