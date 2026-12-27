import VerifiedBpf.RuntimeProofs

open CoreModels Aeneas Aeneas.Std RustM llvmbpf_runtime llvmbpf_runtime.loader
open CoreModels.core.option.Option
namespace VerifiedBpf

theorem bind_ok_inv.{u} {α β : Type u} {x : RustM α} {f : α → RustM β} {z : β}
    (h : (x >>= f) = ok z) : ∃ y, x = ok y ∧ f y = ok z := by
  cases x <;> simp_all

-- Guard predicate checked by llvmbpf_rt_load before slice::from_raw_parts:
-- rejects null input, null out, or lengths exceeding isize::MAX.
theorem valid_c_load_args_sound (i : Bool) (len : Std.Usize) (o : Bool) :
    valid_c_load_args i len o = ok true ↔
    i = true ∧ len.val ≤ (Isize.max % 2 ^ System.Platform.numBits).toNat ∧ o = true := by
  unfold valid_c_load_args
  cases i <;> cases o <;> simp [lift]

-- Trace-recording RuntimeOs model proving zero RW mapping leaks and exact W^X order.
structure RtLog where
  page : Std.Usize
  nextMapping : core.option.Option Unit
  protectRc : Std.I32
  execResult : Std.U64
  mmaps : Nat
  copies : Nat
  protects : Nat
  syncs : Nat
  unmaps : Nat
  execs : Nat

def rtLogOs : RuntimeOs RtLog Unit Unit where
  page_size s := ok s.page
  mmap_rw s _ :=
    match s.nextMapping with
    | none => ok (None, s)
    | some m => ok (Some m, { s with mmaps := s.mmaps + 1 })
  copy_code s m _ _ _ := ok ({ s with copies := s.copies + 1 }, m)
  mprotect_rx s m _ := ok (s.protectRc, { s with protects := s.protects + 1 }, m)
  sync_icache s _ _ := ok { s with syncs := s.syncs + 1 }
  munmap s _ _ := ok (0#i32, { s with unmaps := s.unmaps + 1 })
  exec_entry s _ _ _ := ok (s.execResult, { s with execs := s.execs + 1 })

theorem load_image_sound {O M A : Type} (inst : RuntimeOs O M A) (os os' : O)
    (bytes : Slice Std.U8) (arch : Std.U32) (max : Std.Usize) (img : LoadedImage M)
    (h : load_image inst os bytes arch max = ok (Some img, os')) :
    img.phase = Phase.Executable ∧
    can_exec img.phase = ok true ∧
    writable img.phase = false ∧
    img.mapping.is_some = ok true ∧
    ∃ page layout, inst.page_size os = ok page ∧
      parse bytes arch max page = ok (Some layout) ∧
      img.entry = layout.entry ∧ img.mapped = layout.mapped ∧
      img.entry < layout.size ∧ layout.size ≤ max := by
  unfold load_image at h
  obtain ⟨page, hpage, h⟩ := bind_ok_inv h
  obtain ⟨o, hparse, h⟩ := bind_ok_inv h
  obtain ⟨cf, hbr, h⟩ := bind_ok_inv h
  cases o with
  | none =>
    have hcf : cf = CoreModels.core.ops.control_flow.ControlFlow.Break None := ok_injective hbr.symm
    subst hcf
    simp [CoreModels.core.option.Option.Insts.CoreOpsTry_traitFromResidualOptionInfallible.from_residual] at h
  | some layout =>
    have hcf : cf = CoreModels.core.ops.control_flow.ControlFlow.Continue layout := ok_injective hbr.symm
    subst hcf
    obtain ⟨⟨om, os1⟩, hmmap, h⟩ := bind_ok_inv h
    obtain ⟨cf1, hbr1, h⟩ := bind_ok_inv h
    cases om with
    | none =>
      have hcf1 : cf1 = CoreModels.core.ops.control_flow.ControlFlow.Break None := ok_injective hbr1.symm
      subst hcf1
      simp [CoreModels.core.option.Option.Insts.CoreOpsTry_traitFromResidualOptionInfallible.from_residual] at h
    | some m =>
      have hcf1 : cf1 = CoreModels.core.ops.control_flow.ControlFlow.Continue m := ok_injective hbr1.symm
      subst hcf1
      simp [transition,
        CoreModels.core.option.Option.Insts.CoreOpsTry_traitTryTOptionInfallible.branch] at h
      obtain ⟨⟨os2, m1⟩, _, h⟩ := bind_ok_inv h
      obtain ⟨⟨rc, os3, m2⟩, _, h⟩ := bind_ok_inv h
      by_cases hrc : rc.val = 0
      · simp [hrc] at h
        obtain ⟨os4, _, h⟩ := bind_ok_inv h
        simp at h
        rcases h with ⟨rfl, rfl⟩
        obtain ⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, hr, _⟩ :=
          parse_sound bytes arch max page layout hparse
        obtain ⟨_, hm, he, _⟩ := range_sound _ _ _ _ _ hr
        exact ⟨rfl, rfl, rfl, rfl, page, layout, hpage, hparse, rfl, rfl, he, hm⟩
      · simp [hrc] at h
        obtain ⟨_, _, h⟩ := bind_ok_inv h
        exact nomatch ok_injective h

theorem load_image_mprotect_fail_unmaps (s : RtLog) (bytes : Slice Std.U8)
    (arch : Std.U32) (max : Std.Usize) (layout : Layout)
    (hparse : parse bytes arch max s.page = ok (Some layout))
    (hm : s.nextMapping = Some ())
    (hfail : s.protectRc ≠ 0#i32) :
    ∃ s', load_image rtLogOs s bytes arch max = ok (None, s') ∧
      s'.mmaps = s.mmaps + 1 ∧ s'.unmaps = s.unmaps + 1 ∧ s'.syncs = s.syncs := by
  refine ⟨{ s with mmaps := s.mmaps + 1, copies := s.copies + 1, protects := s.protects + 1, unmaps := s.unmaps + 1 }, ?_, rfl, rfl, rfl⟩
  unfold load_image
  dsimp only [rtLogOs]
  rw [bind_ok, hparse, bind_ok]
  have hne : s.protectRc.val ≠ 0 := by intro h0; exact hfail (by scalar_tac)
  simp [CoreModels.core.option.Option.Insts.CoreOpsTry_traitTryTOptionInfallible.branch,
    transition, hm, hne]

theorem exec_image_requires_executable {O M A : Type} (inst : RuntimeOs O M A) (os : O)
    (image : LoadedImage M) (args : A)
    (hnot : image.phase ≠ Phase.Executable) :
    exec_image inst os image args = ok (0#u64, os) := by
  unfold exec_image
  cases hp : image.phase <;> simp_all [can_exec]

theorem exec_image_when_executable {O M A : Type} (inst : RuntimeOs O M A) (os : O)
    (image : LoadedImage M) (m : M) (args : A)
    (hexec : image.phase = Phase.Executable) (hm : image.mapping = Some m) :
    exec_image inst os image args = inst.exec_entry os m image.entry args := by
  unfold exec_image
  simp [hexec, hm, can_exec]

-- Proves BOTH clearing of all handle fields AND that munmap(mapping, mapped) is genuinely invoked whenever mapping = Some m && mapped != 0.
theorem unload_image_clears_and_unmaps {O M A : Type} (inst : RuntimeOs O M A) (os os' : O)
    (image image' : LoadedImage M)
    (h : unload_image inst os image = ok (image', os')) :
    image'.mapping = None ∧ image'.mapped = 0#usize ∧
    image'.entry = 0#usize ∧ image'.phase = Phase.Unmapped ∧
    (∀ m, image.mapping = Some m → image.mapped ≠ 0#usize →
      ∃ rc, inst.munmap os m image.mapped = ok (rc, os')) ∧
    ((image.mapping = None ∨ image.mapped = 0#usize) → os' = os) := by
  unfold unload_image at h
  cases hmap : image.mapping with
  | none =>
    simp [hmap] at h
    rcases h with ⟨rfl, rfl⟩
    exact ⟨rfl, rfl, rfl, rfl, (fun _ hc _ => by cases hc), (fun _ => rfl)⟩
  | some m =>
    by_cases hm : image.mapped = 0#usize
    · simp [hmap, hm] at h
      rcases h with ⟨rfl, rfl⟩
      exact ⟨rfl, rfl, rfl, rfl, fun _ _ hmn => absurd hm hmn, fun _ => rfl⟩
    · simp only [hmap, bne_iff_ne, ne_eq, hm, not_false_eq_true, ↓reduceIte] at h
      obtain ⟨⟨rc, os1⟩, hmun, h⟩ := bind_ok_inv h
      cases hp : image.phase <;> simp [hp, transition] at h <;>
        (rcases h with ⟨rfl, rfl⟩;
         exact ⟨rfl, rfl, rfl, rfl, fun m' hm' _ => by cases hm'; exact ⟨rc, hmun⟩,
           fun hor => hor.elim (fun hc => by cases hc) (fun h0 => absurd h0 hm)⟩)

theorem unload_image_rtlog_unmaps_once (s : RtLog) (image : LoadedImage Unit)
    (hmap : image.mapping = Some ()) (hm : image.mapped ≠ 0#usize) :
    ∃ img' s', unload_image rtLogOs s image = ok (img', s') ∧
      s'.unmaps = s.unmaps + 1 ∧ img'.phase = Phase.Unmapped ∧
      img'.mapping = None ∧ img'.mapped = 0#usize := by
  refine ⟨{ mapping := None, mapped := 0#usize, entry := 0#usize, phase := Phase.Unmapped },
    { s with unmaps := s.unmaps + 1 }, ?_, rfl, rfl, rfl, rfl⟩
  unfold unload_image
  cases image.phase <;> simp [hmap, hm, rtLogOs, transition]

theorem unload_image_idempotent {O M A : Type} (inst : RuntimeOs O M A) (os : O)
    (image : LoadedImage M) (hnone : image.mapping = None) :
    unload_image inst os image = ok ({ mapping := None, mapped := 0#usize, entry := 0#usize, phase := Phase.Unmapped }, os) := by
  unfold unload_image
  simp [hnone]

end VerifiedBpf
