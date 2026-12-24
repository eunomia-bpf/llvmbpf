import LlvmbpfRuntime.Extraction
import VerifiedBpf.CompilerProofs
open CoreModels Aeneas Aeneas.Std RustM llvmbpf_runtime llvmbpf_runtime.loader
open CoreModels.core.option.Option
namespace VerifiedBpf

def writable : Phase → Bool
  | .Writable => true
  | _ => false

def executable : Phase → Bool
  | .Protected | .Executable => true
  | _ => false

theorem never_rwx (p : Phase) : ¬(writable p ∧ executable p) := by
  cases p <;> simp [writable, executable]

theorem exec_requires_sync (p q : Phase) (e : Event)
    (h : transition p e = ok (Some q)) (hx : can_exec q = ok true) :
    p = .Protected ∧ e = .Sync ∧ q = .Executable := by
  cases q <;> simp [can_exec] at hx
  cases p <;> cases e <;> simp_all [transition]

-- At publication the most recent transition must be a cache sync after
-- protection. The platform implements the visibility effect of Sync.
def phases : List Event → Phase → Prop
  | [], q => q = .Unmapped
  | e :: es, q => ∃ p, phases es p ∧ transition p e = ok (Some q)

theorem publication_order (events : List Event) (q : Phase)
    (path : phases events q) (ready : can_exec q = ok true) :
    ∃ earlier, events = .Sync :: .Protect :: .Map :: earlier ∧ phases earlier .Unmapped := by
  match events with
  | [] =>
    change q = .Unmapped at path
    simp [path, can_exec] at ready
  | e :: es =>
    obtain ⟨p, prior, step⟩ := path
    obtain ⟨rfl, rfl, _⟩ := exec_requires_sync p q e step ready
    match es with
    | [] => cases (show Phase.Protected = .Unmapped from prior)
    | f :: fs =>
      obtain ⟨r, prev, prot⟩ := prior
      have hp : r = .Writable ∧ f = .Protect := by
        cases r <;> cases f <;> simp_all [transition]
      obtain ⟨rfl, rfl⟩ := hp
      match fs with
      | [] => cases (show Phase.Writable = .Unmapped from prev)
      | g :: gs =>
        obtain ⟨a, rest, first⟩ := prev
        have hm : a = .Unmapped ∧ g = .Map := by
          cases a <;> cases g <;> simp_all [transition]
        obtain ⟨rfl, rfl⟩ := hm
        exact ⟨gs, rfl, rest⟩

theorem header_sound (magic tag arch flags reserved : Std.U32)
    (h : valid_header magic tag arch flags reserved = ok true) :
    magic = 1179664982#u32 ∧ flags = 0#u32 ∧ reserved = 0#u32 ∧
    ((arch = 1#u32 ∧ tag = 65537#u32) ∨ (arch = 2#u32 ∧ tag = 131073#u32)) := by
  by_cases hm : magic = 1179664982#u32
  · subst magic
    by_cases ha : arch = 1#u32
    · subst arch
      have m : (1#u32 * 65536#u32 : RustM _) = ok 65536#u32 := by rfl
      have a : (1#u32 + 65536#u32 : RustM _) = ok 65537#u32 := by rfl
      simp [valid_header, m, a] at h
      split_ifs at h <;> simp_all
    · by_cases hb : arch = 2#u32
      · subst arch
        have m : (2#u32 * 65536#u32 : RustM _) = ok 131072#u32 := by rfl
        have a : (1#u32 + 131072#u32 : RustM _) = ok 131073#u32 := by rfl
        simp [valid_header, ha, m, a] at h
        split_ifs at h <;> simp_all
      · simp [valid_header, ha, hb] at h
  · simp [valid_header, hm] at h

theorem range_sound (s e n m : Std.Usize) (a : Std.U32)
    (h : valid_range s e n m a = ok true) :
    s > 0#usize ∧ s ≤ m ∧ e < s ∧ n ≥ 32#usize := by
  unfold valid_range at h
  split_ifs at h <;> simp_all
theorem range_exact (s e n m : Std.Usize) (a : Std.U32)
    (h : valid_range s e n m a = ok true) :
    (n - 32#usize : RustM _) = ok s ∧
    (a ≠ 1#u32 → e &&& 3#usize = 0#usize ∧ s &&& 3#usize = 0#usize) := by
  obtain ⟨hs, hm, he, hn⟩ := range_sound s e n m a h
  simp only [valid_range, hs, hm, he, hn, ite_true] at h
  obtain ⟨k, hk, h⟩ := bind_success h
  simp only [lift, bind_ok] at h
  split_ifs at h <;> simp_all

def accepted (b : Slice Std.U8) (a : Std.U32) (m page : Std.Usize) (l : Layout) : Prop :=
  ∃ n magic tag flags reserved entry size,
    core.slice.Slice.len b = ok n ∧ n ≥ 32#usize ∧
    word b 0#usize = ok magic ∧ word b 4#usize = ok tag ∧
    word b 24#usize = ok flags ∧ word b 28#usize = ok reserved ∧
    word b 8#usize = ok entry ∧ word b 12#usize = ok size ∧
    l.entry = UScalar.cast .Usize entry ∧ l.size = UScalar.cast .Usize size ∧
    valid_header magic tag a flags reserved = ok true ∧
    valid_range l.size l.entry n m a = ok true ∧
    page_aligned_size l.size page = ok (Some l.mapped)

theorem parse_sound (b : Slice Std.U8) (a : Std.U32) (m page : Std.Usize) (l : Layout)
    (h : parse b a m page = ok (Some l)) : accepted b a m page l := by
  unfold parse at h
  obtain ⟨n, hn, h⟩ := bind_success h
  split at h
  · simp at h
  obtain ⟨magic, h1, h⟩ := bind_success h
  obtain ⟨tag, h2, h⟩ := bind_success h
  obtain ⟨flags, h3, h⟩ := bind_success h
  obtain ⟨reserved, h4, h⟩ := bind_success h
  obtain ⟨v, hv, h⟩ := bind_success h
  cases v
  · simp at h
  simp only [ite_true, lift, bind_ok] at h
  obtain ⟨entry, he, h⟩ := bind_success h
  obtain ⟨size, hs, h⟩ := bind_success h
  obtain ⟨r, hr, h⟩ := bind_success h
  cases r
  · simp at h
  simp only [ite_true] at h
  obtain ⟨o, ho, h⟩ := bind_success h
  cases o with
  | none => simp [Insts.CoreOpsTry_traitTry.branch, Insts.CoreOpsTry_traitTryTOptionInfallible.branch, Insts.CoreOpsTry_traitFromResidualOptionNever.from_residual, Insts.CoreOpsTry_traitFromResidualOptionInfallible.from_residual, Some, None] at h
  | some mapped =>
    simp [Insts.CoreOpsTry_traitTry.branch, Insts.CoreOpsTry_traitTryTOptionInfallible.branch, Some] at h
    subst l
    exact ⟨n, magic, tag, flags, reserved, entry, size, hn, (range_sound _ _ _ _ _ hr).2.2.2,
      h1, h2, h3, h4, he, hs, rfl, rfl, hv, hr, ho⟩
theorem page_no_overflow (size page mapped : Std.Usize)
    (h : page_aligned_size size page = ok (Some mapped)) :
    page ≠ 0#usize ∧ CoreModels.core.num.Usize.is_power_of_two page = ok true ∧
    ∃ mask limit sum, (page - 1#usize : RustM _) = ok mask ∧
      (CoreModels.core.num.Usize.MAX - mask : RustM _) = ok limit ∧ size ≤ limit ∧
      (size + mask : RustM _) = ok sum ∧ mapped = sum &&& (~~~mask) := by
  unfold page_aligned_size at h
  split at h
  · simp at h
  obtain ⟨v, hv, h⟩ := bind_success h
  cases v
  · simp at h
  simp only [ite_true] at h
  obtain ⟨mask, hm, h⟩ := bind_success h
  obtain ⟨limit, hl, h⟩ := bind_success h
  split at h
  · simp at h
  obtain ⟨sum, hs, h⟩ := bind_success h
  simp [lift, Some] at h
  refine ⟨by assumption, hv, mask, limit, sum, hm, hl, le_of_not_gt (by assumption), hs, ?_⟩
  exact h.symm

theorem fail_closed (b : Slice Std.U8) (a : Std.U32) (m page : Std.Usize)
    (bad : ∀ l, ¬ accepted b a m page l) :
    ∀ l, parse b a m page ≠ ok (Some l) := by
  intro l h
  exact bad l (parse_sound b a m page l h)
end VerifiedBpf
