import VerifiedBpf.Rfc9669
import VerifiedBpf.SsaWf
open Aeneas Aeneas.Std RustM llvmbpf_compiler llvmbpf_compiler.core
namespace VerifiedBpf
set_option maxHeartbeats 5000000
set_option maxRecDepth 4096
set_option linter.unusedSimpArgs false

theorem endian_operand (i : Insn) (v : valid i = ok true)
    (hc : i.op = 212#u8 ∨ i.op = 220#u8 ∨ i.op = 215#u8) :
    i.imm = 16#i32 ∨ i.imm = 32#i32 ∨ i.imm = 64#i32 := by
  simp only [valid, lift, bind_ok] at v
  obtain ⟨k, _, v⟩ := bind_success v
  obtain ⟨_, _, v⟩ := bind_success v
  obtain ⟨_, _, v⟩ := bind_success v
  obtain ⟨r, _, v⟩ := bind_success v
  cases r
  · simp at v
  clear * - v hc
  rcases hc with h | h | h <;> rw [h] at v
  all_goals
    change (if i.src = 0#u8 then if i.off = 0#i16 then
      match i.imm with
      | 16#iscalar | 32#iscalar | 64#iscalar => ok true
      | _ => ok false
      else ok false else ok false) = ok true at v
    split_ifs at v <;> try (simp at v)
    split at v <;> first | (simp at v; done) | left; assumption | right; left; assumption | right; right; assumption

theorem mov_code (op : Std.U8) (hc : op &&& 7#u8 = 4#u8 ∨ op &&& 7#u8 = 7#u8)
    (hk : (op >>> 4#i32 : RustM _) = ok 11#u8) :
    op = 180#u8 ∨ op = 188#u8 ∨ op = 183#u8 ∨ op = 191#u8 := by
  have shift : (op >>> 4#i32 : RustM _) = ok (⟨op.bv >>> 4⟩ : Std.U8) := by rfl
  rw [shift] at hk
  have a := UScalar.val_eq_of_eq (ok_injective hk)
  change (op.bv.ushiftRight 4).toNat = 11 at a
  have b : (op.bv &&& 7#8).toNat = 4 ∨ (op.bv &&& 7#8).toNat = 7 :=
    hc.imp UScalar.val_eq_of_eq UScalar.val_eq_of_eq
  simp only [BitVec.toNat_ushiftRight, Nat.shiftRight_eq_div_pow, BitVec.toNat_and,
    UScalar.bv_toNat] at a b
  change op.val &&& 7 = 4 ∨ op.val &&& 7 = 7 at b
  have mask : op.val &&& 7 = op.val % 8 := Nat.and_two_pow_sub_one_eq_mod _ 3
  rw [mask] at b
  have a2 : op.val / 16 = 11 := by
    have t := (BitVec.toNat_ushiftRight op.bv 4).symm.trans a
    rw [Nat.shiftRight_eq_div_pow, UScalar.bv_toNat] at t
    exact t
  have h : op.val = 180 ∨ op.val = 188 ∨ op.val = 183 ∨ op.val = 191 := by omega
  exact h.imp UScalar.eq_of_val_eq (Or.imp UScalar.eq_of_val_eq (Or.imp UScalar.eq_of_val_eq UScalar.eq_of_val_eq))

theorem mov_operand (i : Insn) (v : valid i = ok true)
    (hc : i.op &&& 7#u8 = 4#u8 ∨ i.op &&& 7#u8 = 7#u8)
    (hk : (i.op >>> 4#i32 : RustM _) = ok 11#u8) (ne : i.off ≠ 0#i16) :
    i.off = 8#i16 ∨ i.off = 16#i16 ∨ i.off = 32#i16 := by
  have code := mov_code _ hc hk
  simp only [valid, lift, bind_ok, hk] at v
  obtain ⟨_, _, v⟩ := bind_success v
  obtain ⟨_, _, v⟩ := bind_success v
  obtain ⟨r, _, v⟩ := bind_success v
  cases r
  · simp at v
  clear * - v ne code
  rcases code with h | h | h | h <;> rw [h] at v
  · change (if i.src = 0#u8 then if i.off = 0#i16 then ok true else ok false else ok false) = ok true at v
    simp [ne] at v
  · change (if i.imm = 0#i32 then if i.off = 0#i16 then ok true else
      if i.off = 8#i16 then ok true else if i.off = 16#i16 then ok true else ok false
      else ok false) = ok true at v
    split_ifs at v <;> simp_all
  · change (if i.src = 0#u8 then if i.off = 0#i16 then ok true else ok false else ok false) = ok true at v
    simp [ne] at v
  · change (if i.imm = 0#i32 then if i.off = 0#i16 then ok true else
      if i.off = 8#i16 then ok true else if i.off = 16#i16 then ok true else ok (decide (i.off = 32#i16))
      else ok false) = ok true at v
    split_ifs at v <;> simp_all

def NoWrite10 : Bpf → Prop
  | .Arithmetic _ _ d _ | .Endian d .. | .Load d .. | .Immediate d _ | .Slot d _ =>
      d ≠ 10#u8
  | .Atomic _ _ _ r op fetch => fetch → op ≠ .Cmp → r ≠ 10#u8
  | _ => True

theorem atomic_destination (j : Insn) (v : valid j = ok true)
    (code : j.op = 195#u8 ∨ j.op = 219#u8) (k : Std.I32) (op : Rmw)
    (hk : (j.imm >>> 4#i32 : RustM _) = ok k) (ho : Rfc9669.atomicOp k = ok op)
    (f : (j.imm &&& 1#i32 != 0#i32) = true) (ne : op ≠ .Cmp) : j.src ≠ 10#u8 := by
  obtain ⟨_, ws, _, hs, _, _, _, dst⟩ := instruction_registers j v
  apply dst
  have neq : j.imm ≠ 241#i32 := by
    intro h
    rw [h] at hk
    have eq : (241#i32 >>> 4#i32 : RustM Std.I32) = ok 15#i32 := by rfl
    rw [eq] at hk
    rw [← ok_injective hk] at ho
    exact ne (ok_injective ho).symm
  rcases code with h|h <;>
    simp (config := {decide := true}) only [writes_src, h, lift, bind_ok, ite_true, ite_false, f, show (j.imm != 241#i32) = true by simpa using neq] at hs <;> exact (ok_injective hs).symm


theorem valid_dst (j : Insn) (v : valid j = ok true)
    (h : j.op = 24#u8 ∨ j.op &&& 7#u8 = 1#u8 ∨ j.op &&& 7#u8 = 4#u8 ∨ j.op &&& 7#u8 = 7#u8) :
    j.dst ≠ 10#u8 := by
  obtain ⟨wd, _, hd, _, _, _, dst, _⟩ := instruction_registers j v
  apply dst
  apply ok_injective
  rw [← hd]
  simp only [writes_dst, lift, bind_ok]
  rcases h with e|e|e|e <;> rw [e]
  all_goals erw [bind_ok]; rfl

open Rfc9669

theorem decoded_operands {b : Slice Std.U8} {p : Std.Usize} {i : Bpf}
    (h : RawEntry b (p,i)) : WidthOK i ∧ NoWrite10 i := by
  obtain ⟨slot,j,ho,hj,v⟩ := h
  change specAt b p slot = ok i at ho
  change fields b p = ok j at hj
  simp only [specAt, hj, bind_ok] at ho
  obtain ⟨k,hk,ho⟩ := bind_success ho
  obtain ⟨w,hw,ho⟩ := bind_success ho
  obtain ⟨a,_,ho⟩ := bind_success ho
  have width : w = 8#u8 ∨ w = 16#u8 ∨ w = 32#u8 ∨ w = 64#u8 := by
    unfold size at hw
    split at hw <;> rw [← ok_injective hw] <;> decide
  clear * - v ho width hk
  unfold opcode at ho
  split at ho
  all_goals try split at ho
  all_goals
    repeat' first | obtain ⟨_, _, ho⟩ := bind_success ho
    rw [← ok_injective ho]
    try exact ⟨True.intro, True.intro⟩
    try exact ⟨True.intro, valid_dst j v (.inl (by assumption))⟩
    try exact ⟨width, True.intro⟩
    try exact ⟨width, valid_dst j v (.inr (.inl (by assumption)))⟩
  all_goals
    try
      have he : j.op = 212#u8 ∨ j.op = 220#u8 ∨ j.op = 215#u8 := by
        first | left; assumption | right; left; assumption | right; right; assumption
      have hd := valid_dst j v (by rcases he with e|e|e <;> rw [e] <;> decide)
      refine ⟨?_, hd⟩
      rcases endian_operand j v he with e|e|e <;> rw [e] <;> simp only [WidthOK] <;> decide
  all_goals
    try
      rename_i code hk' u op hop
      exact ⟨True.intro, atomic_destination j v (by first | left; assumption | right; assumption) code op hk' hop⟩
  all_goals
    have hc : j.op &&& 7#u8 = 4#u8 ∨ j.op &&& 7#u8 = 7#u8 := by first | left; assumption | right; assumption
    refine ⟨?_, valid_dst j v (.inr (.inr hc))⟩
    rename_i op hop
    unfold arithmetic at hop
    split at hop
    all_goals try (rw [← ok_injective hop]; exact True.intro)
    split at hop
    · rw [← ok_injective hop]; exact True.intro
    · rw [← ok_injective hop]
      rcases mov_operand j v hc hk (by assumption) with e|e|e <;> rw [e] <;> simp only [WidthOK] <;> decide


-- A return changes the active frame, including the failure return of
-- a missing environment entry. No instruction writes the frame pointer.
def inFrame (o : Oracle) : Bpf → Prop
  | .Local _ | .Exit => False
  | .Slot _ k => o.env && o.slots && decide (k.val < o.slotCount)
  | .Helper k => o.env && o.helpers && decide (k.val < o.helperCount) && o.present k.val
  | _ => True

theorem frame_step (o : Oracle) (s : State) (i : Bpf)
    (live : s.halted = false) (stay : inFrame o i) (h : NoWrite10 i) :
    (EbpfSem.step o s i).frames = s.frames ∧ (EbpfSem.step o s i).regs 10 = s.regs 10 := by
  have diff (r : Std.U8) (ne : r ≠ 10#u8) : 10 ≠ r.val :=
    fun e => ne (UScalar.eq_of_val_eq e.symm)
  cases i
  case Atomic d k wide r op f =>
    cases f
    · simp [EbpfSem.step, live, advance]
    cases op
    case Cmp => simp [EbpfSem.step, live, advance, writeReg]
    all_goals
      have e := diff r (h rfl (by intro eq; cases eq))
      simp [EbpfSem.step, live, advance, writeReg, e]
  all_goals simp only [inFrame, NoWrite10] at stay h
  all_goals
    first
    | have e := diff _ h
      simp only [EbpfSem.step, live, Bool.false_eq_true, ite_false, stay, ite_true,
        advance, writeReg, e, and_self]
    | simp [EbpfSem.step, live, advance, writeReg, stay]

theorem r10_preserved_by_valid {b : Slice Std.U8} {p : Std.Usize} {i : Bpf}
    (o : Oracle) (s : State) (h : RawEntry b (p,i)) (live : s.halted = false)
    (stay : inFrame o i) : (EbpfSem.step o s i).regs 10 = s.regs 10 :=
  (frame_step o s i live stay (decoded_operands h).2).2

-- A balanced execution may contain arbitrarily nested matched calls.
inductive Balanced (o : Oracle) (m : llvmbpf_compiler.core.Module) : State → State → Prop
  | refl (s) : Balanced o m s s
  | step {s t i} : s.halted = false → fetch m s.pc = some i → inFrame o i →
      NoWrite10 i → Balanced o m (EbpfSem.step o s i) t → Balanced o m s t
  | nested {s u t k} : s.halted = false → fetch m s.pc = some (.Local k) →
      Balanced o m (EbpfSem.step o s (.Local k)) u → u.halted = false →
      fetch m u.pc = some .Exit → Balanced o m (EbpfSem.step o u .Exit) t → Balanced o m s t

theorem balanced_frames {o : Oracle} {m : llvmbpf_compiler.core.Module} {s t : State}
    (run : Balanced o m s t) : t.frames = s.frames := by
  induction run with
  | refl => rfl
  | step live _ stay h _ ih => exact ih.trans (frame_step _ _ _ live stay h).1
  | nested live _ _ ret _ _ inner outer =>
    rw [outer]
    simp [EbpfSem.step, live, localCall] at inner
    simp [EbpfSem.step, ret, returnFrom, inner, writeReg]

def Restored (s u t : State) : Prop :=
  t.pc = s.pc + 1 ∧ t.frames = s.frames ∧ t.regs 0 = u.regs 0 ∧
  ∀ r, 6 ≤ r → r ≤ 10 → t.regs r = s.regs r

theorem local_call_preserves_caller_frame {o : Oracle} {m : llvmbpf_compiler.core.Module}
    {s u : State} {k : Std.Usize} (live : s.halted = false) (_call : fetch m s.pc = some (.Local k))
    (inner : Balanced o m (EbpfSem.step o s (.Local k)) u)
    (ret : u.halted = false) (_exit : fetch m u.pc = some .Exit) :
    Restored s u (EbpfSem.step o u .Exit) := by
  have hs := balanced_frames inner
  simp [EbpfSem.step, live, localCall] at hs
  simp [Restored, EbpfSem.step, ret, returnFrom, hs, writeReg]
  intro r lo _ h
  exact False.elim ((Nat.ne_of_gt (Nat.lt_of_lt_of_le (by decide : 0 < 6) lo)) h)
end VerifiedBpf
