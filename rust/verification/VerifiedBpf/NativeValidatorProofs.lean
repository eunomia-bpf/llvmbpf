import VerifiedBpf.RuntimeProofs
import VerifiedBpf.Rfc9669

open CoreModels Aeneas Aeneas.Std RustM llvmbpf_runtime_core.validator
open Aeneas.Std hiding namespace core alloc
namespace VerifiedBpf

set_option maxHeartbeats 2000000
set_option maxRecDepth 4096

inductive NativeBoundary (arch : Std.U32) (code : Slice Std.U8) : Std.Usize → Prop where
  | start : NativeBoundary arch code 0#usize
  | next {p n q} : NativeBoundary arch code p → size arch code p = ok n →
      n ≠ 0#usize → (p + n : RustM _) = ok q → NativeBoundary arch code q

theorem landing_scan (arch : Std.U32) (code : Slice Std.U8) (target : Std.I64)
    (p : Std.Usize) (fromZero : NativeBoundary arch code p)
    (run : boundary_loop arch code target p = ok true) :
    NativeBoundary arch code (IScalar.hcast .Usize target) := by
  unfold boundary_loop at run
  rw [loop.eq_def] at run
  obtain ⟨result, body, rest⟩ := bind_success run
  simp only [boundary_loop.body, lift, bind_ok] at body
  split at body
  · rename_i lt
    obtain ⟨n, hs, body⟩ := bind_success body
    split at body
    · rw [← ok_injective body] at rest
      simp at rest
    rename_i positive
    obtain ⟨q, plus, body⟩ := bind_success body
    rw [← ok_injective body] at rest
    exact landing_scan arch code target q (.next fromZero hs positive plus) rest
  · rw [← ok_injective body] at rest
    simp at rest
    exact rest ▸ fromZero
termination_by (IScalar.hcast .Usize target).val - p.val
decreasing_by
  have inc := add_value plus
  have hn : n.val ≠ 0 := by scalar_tac
  have hp : p.val < (IScalar.hcast .Usize target).val := by assumption
  omega


theorem anchor_exact {p a : Std.Usize} (h : anchor p = ok a) :
    a.val = p.val / 256 * 256 := by
  unfold anchor at h
  obtain ⟨i, div, mul⟩ := bind_success h
  have eq := UScalar.tryMk_eq .Usize (i.val * (256#usize).val)
  change UScalar.tryMk .Usize (i.val * (256#usize).val) = ok a at mul
  rw [mul] at eq
  simp at eq
  have dv := UScalar.div_spec p (y := 256#usize) (by decide)
  rw [div] at dv
  simp at dv
  omega

theorem target_cast {t : Std.I64} {length : Std.Usize}
    (lo : 0#i64 ≤ t) (hi : t < UScalar.hcast .I64 length) :
    (IScalar.hcast .Usize t).val < length.val := by
  change (0 : Int) ≤ t.val at lo
  change t.val < (UScalar.hcast .I64 length).val at hi
  rw [IScalar.hcast_val_eq]
  rw [UScalar.hcast_val_eq] at hi
  change t.val < Int.bmod length.val 18446744073709551616 at hi
  simp only [Int.bmod] at hi
  have bound : t.val < length.val := by norm_num at hi; split_ifs at hi <;> omega
  obtain ⟨n, hn⟩ := Int.eq_ofNat_of_zero_le lo
  have cast : (2 : Int) ^ UScalarTy.Usize.numBits = ((2 ^ UScalarTy.Usize.numBits : Nat) : Int) := by rw [Nat.cast_pow, Nat.cast_ofNat]
  rw [hn, cast, ← Int.natCast_emod, Int.toNat_natCast]
  exact lt_of_le_of_lt (Nat.mod_le _ _) (by omega)

def Restarts (arch : Std.U32) (code : Slice Std.U8) (length : Std.Usize) : Prop :=
  ∀ a : Std.Usize, a.val % 256 = 0 → a.val ≤ length.val → NativeBoundary arch code a

def Landing (arch : Std.U32) (code : Slice Std.U8) (length : Std.Usize)
    (target : Std.I64) : Prop :=
  0#i64 ≤ target ∧ target < UScalar.hcast .I64 length ∧
    NativeBoundary arch code (IScalar.hcast .Usize target)

theorem branch_lands {arch : Std.U32} {code : Slice Std.U8} {length : Std.Usize}
    (hl : core.slice.Slice.len code = ok length) (t : Std.I64)
    (starts : Restarts arch code length) (run : boundary arch code t = ok true) : Landing arch code length t := by
  simp only [boundary, hl, lift, bind_ok] at run
  split at run
  · simp at run
  split at run
  · simp at run
  obtain ⟨a, block, run⟩ := bind_success run
  have lo : 0#i64 ≤ t := le_of_not_gt (by assumption)
  have hi : t < UScalar.hcast .I64 length := lt_of_not_ge (by assumption)
  have bound := target_cast lo hi
  have eq := anchor_exact block
  exact ⟨lo, hi, landing_scan arch code t a (starts a (by omega) (by omega)) run⟩

def Targets (arch : Std.U32) (code : Slice Std.U8) (length p q : Std.Usize) : Prop :=
  ∀ t, branch arch code p q = ok (.Some t) → Landing arch code length t

inductive NativeScan (arch : Std.U32) (code : Slice Std.U8) (length : Std.Usize) :
    Std.Usize → Prop where
  | done : NativeScan arch code length length
  | step {p n q} : size arch code p = ok n → (p + n : RustM _) = ok q →
      p < q → q ≤ length → user_opcode arch code p = ok true →
      q.val ≤ p.val / 256 * 256 + 256 →
      (Restarts arch code length → Targets arch code length p q) → NativeScan arch code length q →
      NativeScan arch code length p

theorem native_step_sound {arch : Std.U32} {code : Slice Std.U8} {length p q : Std.Usize}
    (hl : core.slice.Slice.len code = ok length)
    (h : valid_step arch code p q = ok true) :
    p < q ∧ q ≤ length ∧ user_opcode arch code p = ok true ∧
      q.val ≤ p.val / 256 * 256 + 256 ∧
      (Restarts arch code length → Targets arch code length p q) := by
  simp only [valid_step, hl, bind_ok] at h
  split at h
  · simp at h
  split at h
  · simp at h
  refine ⟨lt_of_not_ge (by assumption), le_of_not_gt (by assumption), ?_⟩
  split at h
  case' isTrue =>
    obtain ⟨b, _, h⟩ := bind_success h
    cases b
    · simp at h
  all_goals
    obtain ⟨a, start, h⟩ := bind_success h
    obtain ⟨limit, add, h⟩ := bind_success h
    split at h
    · simp at h
    obtain ⟨pass, hp, h⟩ := bind_success h
    cases pass
    · simp at h
    have bound : q.val ≤ limit.val := le_of_not_gt (by assumption)
    rw [add_value add, anchor_exact start] at bound
    refine ⟨hp, by simpa using bound, ?_⟩
    intro starts t ht
    simp only [ht, bind_ok] at h
    exact branch_lands hl t starts h

theorem scan_sound (arch : Std.U32) (code : Slice Std.U8) (length p : Std.Usize)
    (hl : core.slice.Slice.len code = ok length) (hp : p ≤ length)
    (run : scan_loop arch code p true = ok true) : NativeScan arch code length p := by
  unfold scan_loop at run
  rw [loop.eq_def] at run
  obtain ⟨result, body, rest⟩ := bind_success run
  simp only [scan_loop.body, hl, bind_ok, ite_true] at body
  split at body
  · rename_i lt
    obtain ⟨n, hs, body⟩ := bind_success body
    obtain ⟨q, plus, body⟩ := bind_success body
    obtain ⟨valid, good, body⟩ := bind_success body
    rw [← ok_injective body] at rest
    change scan_loop arch code q valid = ok true at rest
    cases valid
    · unfold scan_loop at rest
      rw [loop.eq_def] at rest
      simp [scan_loop.body] at rest
    obtain ⟨inc, bound, user, fits, landing⟩ := native_step_sound hl good
    exact .step hs plus inc bound user fits landing (scan_sound arch code length q hl bound rest)
  · have eq := le_antisymm hp (le_of_not_gt (by assumption))
    rw [eq]
    exact .done
termination_by length.val - p.val
decreasing_by
  have h₁ : p.val < q.val := by assumption
  have h₂ : q.val ≤ length.val := by assumption
  omega

theorem native_scan_complete (arch : Std.U32) (code : Slice Std.U8) (entry : Std.Usize)
    (h : verify_native arch code entry = ok true) :
    ∃ length, core.slice.Slice.len code = ok length ∧ NativeScan arch code length 0#usize := by
  unfold verify_native at h
  split at h
  · split at h
    · simp at h
    obtain ⟨empty, _, h⟩ := bind_success h
    cases empty
    · obtain ⟨length, hl, h⟩ := bind_success h
      obtain ⟨_, _, h⟩ := bind_success h
      split_ifs at h <;> try simp at h
      exact ⟨length, hl, scan_sound arch code length _ hl (by scalar_tac) h⟩
    · simp at h
  · obtain ⟨empty, _, h⟩ := bind_success h
    cases empty
    · obtain ⟨length, hl, h⟩ := bind_success h
      obtain ⟨_, _, h⟩ := bind_success h
      split_ifs at h <;> try simp at h
      exact ⟨length, hl, scan_sound arch code length _ hl (by scalar_tac) h⟩
    · simp at h

-- The predicate is about decoded heads. An immediate may contain arbitrary
-- bytes, including the two bytes of SYSCALL.
def X86User (code : Slice Std.U8) (p : Std.Usize) : Prop :=
  ∃ first, Slice.index_usize code p = ok first ∧
    first ≠ 205#u8 ∧ first ≠ 204#u8 ∧ first ≠ 244#u8 ∧ first ≠ 250#u8 ∧ first ≠ 251#u8 ∧
    (first = 15#u8 → ∃ q second, (p + 1#usize : RustM _) = ok q ∧
      Slice.index_usize code q = ok second ∧ second ≠ 5#u8 ∧ second ≠ 52#u8 ∧
      second ≠ 11#u8 ∧ second ≠ 48#u8 ∧ second ≠ 50#u8)

def ArmUser (code : Slice Std.U8) (p : Std.Usize) : Prop :=
  ∃ q top, (p + 3#usize : RustM _) = ok q ∧ Slice.index_usize code q = ok top ∧ top ≠ 212#u8

inductive AllHeads (arch : Std.U32) (code : Slice Std.U8) (length : Std.Usize)
    (user : Std.Usize → Prop) : Std.Usize → Prop where
  | done : AllHeads arch code length user length
  | step {p n q} : size arch code p = ok n → (p + n : RustM _) = ok q →
      p < q → q ≤ length → user p → Targets arch code length p q →
      AllHeads arch code length user q → AllHeads arch code length user p

-- No decoded unit can cover a restart point in its interior. Consequently
-- a scan from the nearest restart is a suffix of the scan from the entry.
theorem restart_boundary {arch : Std.U32} {code : Slice Std.U8} {length p : Std.Usize}
    (scanned : NativeScan arch code length p) (a : Std.Usize)
    (aligned : a.val % 256 = 0) (last : a.val ≤ length.val)
    (before : p.val ≤ a.val) (atPc : NativeBoundary arch code p) :
    NativeBoundary arch code a := by
  induction scanned with
  | done =>
    have eq : length = a := by scalar_tac
    exact eq ▸ atPc
  | @step p n q hs plus inc _ _ fits _ _ ih =>
    by_cases eq : p = a
    · exact eq ▸ atPc
    have lt : p.val < a.val := by scalar_tac
    have next : q.val ≤ a.val := by omega
    have pos : n ≠ 0#usize := by
      have := add_value plus
      scalar_tac
    exact ih next (.next atPc hs pos plus)

theorem checked_heads {arch : Std.U32} {code : Slice Std.U8} {entry : Std.Usize}
    (run : verify_native arch code entry = ok true) (user : Std.Usize → Prop)
    (spec : ∀ p, user_opcode arch code p = ok true → user p) :
    ∃ length, core.slice.Slice.len code = ok length ∧ AllHeads arch code length user 0#usize := by
  obtain ⟨length, hl, scanned⟩ := native_scan_complete _ _ _ run
  refine ⟨length, hl, ?_⟩
  have starts : Restarts arch code length := fun a aligned last =>
    restart_boundary scanned a aligned last (by scalar_tac) .start
  generalize eq : 0#usize = startPc at scanned ⊢
  clear eq
  induction scanned with
  | done => exact .done
  | step hs add lt le guard _ targets _ ih => exact .step hs add lt le (spec _ guard) (targets starts) ih

theorem verify_native_no_priv_arm64 (code : Slice Std.U8) (entry : Std.Usize)
    (run : verify_native 2#u32 code entry = ok true) :
    ∃ length, core.slice.Slice.len code = ok length ∧
      AllHeads 2#u32 code length (ArmUser code) 0#usize := by
  apply checked_heads run
  intro p h
  simp only [user_opcode, ite_true] at h
  obtain ⟨q, add, h⟩ := bind_success h
  obtain ⟨top, read, h⟩ := bind_success h
  exact ⟨q, top, add, read, by simpa using h⟩

theorem verify_native_no_priv_x86 (code : Slice Std.U8) (entry : Std.Usize)
    (run : verify_native 1#u32 code entry = ok true) :
    ∃ length, core.slice.Slice.len code = ok length ∧
      AllHeads 1#u32 code length (X86User code) 0#usize := by
  apply checked_heads run
  intro p h
  simp only [user_opcode, show (1#u32 : Std.U32) ≠ 2#u32 by decide, ite_false] at h
  obtain ⟨first, read, h⟩ := bind_success h
  refine ⟨first, read, ?_⟩
  split at h
  · rename_i eq
    subst first
    obtain ⟨q, add, h⟩ := bind_success h
    obtain ⟨second, read2, h⟩ := bind_success h
    refine ⟨by decide, by decide, by decide, by decide, by decide,
      fun _ => ⟨q, second, add, read2, ?_⟩⟩
    split_ifs at h <;> simp_all
  · split_ifs at h <;> simp_all

open llvmbpf_compiler_core
def Payload (image code : Slice Std.U8) : Prop :=
  alloc.vec.Vec.Insts.CoreOpsIndexIndex.index
    (core.ops.range.RangeFromUsize.Insts.CoreSliceIndexSliceIndexSliceSlice Std.U8)
    image { start := 32#usize } = ok code

theorem compiled_checked (source : Slice Std.U8) (arch : Std.U32) (image : Slice Std.U8)
    (compiled : native.compile source arch = ok (.Some image)) :
    (∃ program, decode_program source = ok (.Some program)) ∧
    ∃ code, Payload image code ∧ llvmbpf_runtime_core.validator.verify_native arch code 0#usize = ok true := by
  unfold native.compile at compiled
  obtain ⟨program, dec, compiled⟩ := bind_success compiled
  cases program with
  | none =>
    erw [bind_ok] at compiled
    change ok none = ok (some image) at compiled
    simp at compiled
  | some program =>
    refine ⟨⟨program, dec⟩, ?_⟩
    erw [bind_ok] at compiled
    obtain ⟨_, _, compiled⟩ := bind_success compiled
    obtain ⟨⟨_, _⟩, _, compiled⟩ := bind_success compiled
    obtain ⟨_, _, compiled⟩ := bind_success compiled
    obtain ⟨_, _, compiled⟩ := bind_success compiled
    obtain ⟨_, _, compiled⟩ := bind_success compiled
    split at compiled
    · simp at compiled
    obtain ⟨⟨⟨_, _⟩, _⟩, _, compiled⟩ := bind_success compiled
    iterate 16
      obtain ⟨_, _, compiled⟩ := bind_success compiled
    unfold native.checked_image at compiled
    obtain ⟨code, payload, compiled⟩ := bind_success compiled
    obtain ⟨pass, accepted, compiled⟩ := bind_success compiled
    cases pass
    · simp at compiled
    apply ok_injective at compiled
    cases compiled
    exact ⟨code, payload, accepted⟩

theorem push_bytes (code part : Slice Std.U8) (i : Std.Usize) (out : Slice Std.U8)
    (run : native.bytes_loop code part i = ok out) :
    out.val = code.val ++ part.val.drop i.val := by
  unfold native.bytes_loop at run
  rw [loop.eq_def] at run
  obtain ⟨result, body, rest⟩ := bind_success run
  unfold native.bytes_loop.body at body
  obtain ⟨length, hl, body⟩ := bind_success body
  have he : length.val = part.val.length := by
    unfold core.slice.Slice.len rust_primitives.slice.slice_length at hl
    simp at hl
    subst length
    simp
  split at body
  · rename_i lt
    obtain ⟨byte, get, body⟩ := bind_success body
    obtain ⟨more, append, body⟩ := bind_success body
    obtain ⟨j, add, body⟩ := bind_success body
    rw [← ok_injective body] at rest
    rw [push_bytes more part j out rest, push_value append, add_value add]
    have bound : i.val < part.val.length := he ▸ (show i.val < length.val from lt)
    rw [List.drop_eq_getElem_cons bound]
    simp [Slice.index_usize, bound] at get
    simp [get]
  · rw [← ok_injective body] at rest
    change ok code = ok out at rest
    rw [← ok_injective rest]
    have le : part.val.length ≤ i.val := by rw [← he]; exact le_of_not_gt (by assumption)
    simp [List.drop_eq_nil_of_le le]
termination_by part.val.length - i.val
decreasing_by
  have eq := add_value add
  have bound : i.val < length.val := by assumption
  simp at eq
  omega

def directArithmetic (wide : Bool) (op : Alu) : Prop :=
  match op with
  | .Div .. => False
  | .Sx bits => bits = 8#u8 ∨ bits = 16#u8 ∨ (wide = true ∧ bits = 32#u8)
  | _ => True


-- These are the legal sign-extension widths. Division uses a multi-instruction
-- sequence with its own proof on each target.
def legalArithmetic (wide : Bool) (op : Alu) : Prop :=
  match op with
  | .Div .. => True
  | _ => directArithmetic wide op

def arithmeticWriteback (s : State) (dst : Std.U8) (result : Option (BitVec 64)) :=
  result.map (writeReg (advance s) dst.val)

end VerifiedBpf
