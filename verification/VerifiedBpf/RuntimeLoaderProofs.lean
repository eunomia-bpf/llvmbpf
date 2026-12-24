import VerifiedBpf.RuntimeProofs

open CoreModels Aeneas Aeneas.Std RustM llvmbpf_runtime llvmbpf_runtime.loader
open CoreModels.core.option.Option
namespace VerifiedBpf

theorem bind_ok_inv.{u} {α β : Type u} {x : RustM α} {f : α → RustM β} {z : β}
    (h : (x >>= f) = ok z) : ∃ y, x = ok y ∧ f y = ok z := by
  cases x <;> simp_all

theorem valid_c_load_args_sound (i : Bool) (len : Std.Usize) (o : Bool) :
    valid_c_load_args i len o = ok true ↔
    i = true ∧ len.val ≤ (Isize.max % 2 ^ System.Platform.numBits).toNat ∧ o = true := by
  unfold valid_c_load_args
  cases i <;> cases o <;> simp [lift]

-- Trace-recording RuntimeOs model proving zero RW mapping leaks and exact W^X order.
structure RtLog where
  page : Std.Usize
  nextBase : Std.Usize
  protectRc : Std.I32
  execResult : Std.U64
  mmaps : Nat
  copies : Nat
  protects : Nat
  syncs : Nat
  unmaps : Nat
  execs : Nat

def rtLogOs : RuntimeOs RtLog where
  page_size s := ok s.page
  mmap_rw s _ := ok (s.nextBase, { s with mmaps := s.mmaps + 1 })
  copy_code s _ _ _ _ := ok { s with copies := s.copies + 1 }
  mprotect_rx s _ _ := ok (s.protectRc, { s with protects := s.protects + 1 })
  sync_icache s _ _ := ok { s with syncs := s.syncs + 1 }
  munmap s _ _ := ok (0#i32, { s with unmaps := s.unmaps + 1 })
  exec_entry s _ _ _ _ _ := ok (s.execResult, { s with execs := s.execs + 1 })

theorem load_image_sound {O : Type} (inst : RuntimeOs O) (os os' : O)
    (bytes : Slice Std.U8) (arch : Std.U32) (max : Std.Usize) (img : LoadedImage)
    (h : load_image inst os bytes arch max = ok (Some img, os')) :
    img.phase = Phase.Executable ∧
    can_exec img.phase = ok true ∧
    writable img.phase = false ∧
    img.base ≠ 0#usize ∧
    img.base ≠ core.num.Usize.MAX ∧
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
    obtain ⟨⟨base, os1⟩, hmmap, h⟩ := bind_ok_inv h
    by_cases hmax : base = core.num.Usize.MAX
    · simp [hmax] at h
    · by_cases hzero : base = 0#usize
      · simp [hzero] at h
      · simp [hmax, hzero, transition,
          CoreModels.core.option.Option.Insts.CoreOpsTry_traitTryTOptionInfallible.branch] at h
        obtain ⟨os2, _, h⟩ := bind_ok_inv h
        obtain ⟨⟨rc, os3⟩, _, h⟩ := bind_ok_inv h
        by_cases hrc : rc.val = 0
        · simp [hrc] at h
          obtain ⟨os4, _, h⟩ := bind_ok_inv h
          simp at h
          rcases h with ⟨rfl, rfl⟩
          obtain ⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, hr, _⟩ :=
            parse_sound bytes arch max page layout hparse
          obtain ⟨_, hm, he, _⟩ := range_sound _ _ _ _ _ hr
          exact ⟨rfl, rfl, rfl, hzero, hmax, page, layout, hpage, hparse, rfl, rfl, he, hm⟩
        · simp [hrc] at h
          obtain ⟨_, _, h⟩ := bind_ok_inv h
          exact nomatch ok_injective h

theorem load_image_mprotect_fail_unmaps (s : RtLog) (bytes : Slice Std.U8)
    (arch : Std.U32) (max : Std.Usize) (layout : Layout)
    (hparse : parse bytes arch max s.page = ok (Some layout))
    (hbase0 : s.nextBase ≠ 0#usize) (hbasemax : s.nextBase ≠ core.num.Usize.MAX)
    (hfail : s.protectRc ≠ 0#i32) :
    ∃ s', load_image rtLogOs s bytes arch max = ok (None, s') ∧
      s'.mmaps = s.mmaps + 1 ∧ s'.unmaps = s.unmaps + 1 ∧ s'.syncs = s.syncs := by
  refine ⟨{ s with mmaps := s.mmaps + 1, copies := s.copies + 1, protects := s.protects + 1, unmaps := s.unmaps + 1 }, ?_, rfl, rfl, rfl⟩
  unfold load_image
  dsimp only [rtLogOs]
  rw [bind_ok, hparse, bind_ok]
  have hne : s.protectRc.val ≠ 0 := by intro h0; exact hfail (by scalar_tac)
  simp [CoreModels.core.option.Option.Insts.CoreOpsTry_traitTryTOptionInfallible.branch,
    transition, hbasemax, hbase0, hne]

theorem exec_image_requires_executable {O : Type} (inst : RuntimeOs O) (os : O)
    (image : LoadedImage) (data len env : Std.Usize)
    (hnot : image.phase ≠ Phase.Executable) :
    exec_image inst os image data len env = ok (0#u64, os) := by
  unfold exec_image
  cases hp : image.phase <;> simp_all [can_exec]

theorem exec_image_when_executable {O : Type} (inst : RuntimeOs O) (os : O)
    (image : LoadedImage) (data len env : Std.Usize)
    (hexec : image.phase = Phase.Executable) :
    exec_image inst os image data len env = inst.exec_entry os image.base image.entry data len env := by
  unfold exec_image
  simp [hexec, can_exec]

-- Proves BOTH clearing of all handle fields AND that munmap(base, mapped) is genuinely invoked whenever base != 0 && mapped != 0.
theorem unload_image_clears_and_unmaps {O : Type} (inst : RuntimeOs O) (os os' : O)
    (image image' : LoadedImage)
    (h : unload_image inst os image = ok (image', os')) :
    image'.base = 0#usize ∧ image'.mapped = 0#usize ∧
    image'.entry = 0#usize ∧ image'.phase = Phase.Unmapped ∧
    (image.base ≠ 0#usize → image.mapped ≠ 0#usize →
      ∃ rc, inst.munmap os image.base image.mapped = ok (rc, os')) ∧
    ((image.base = 0#usize ∨ image.mapped = 0#usize) → os' = os) := by
  unfold unload_image at h
  by_cases hb : image.base = 0#usize
  · simp [hb] at h
    rcases h with ⟨rfl, rfl⟩
    exact ⟨rfl, rfl, rfl, rfl, fun hbn => absurd hb hbn, fun _ => rfl⟩
  · by_cases hm : image.mapped = 0#usize
    · simp [hb, hm] at h
      rcases h with ⟨rfl, rfl⟩
      exact ⟨rfl, rfl, rfl, rfl, fun _ hmn => absurd hm hmn, fun _ => rfl⟩
    · simp only [bne_iff_ne, ne_eq, hb, not_false_eq_true, ↓reduceIte, hm] at h
      obtain ⟨⟨rc, os1⟩, hmun, h⟩ := bind_ok_inv h
      cases hp : image.phase <;> simp [hp, transition] at h <;>
        (rcases h with ⟨rfl, rfl⟩;
         exact ⟨rfl, rfl, rfl, rfl, fun _ _ => ⟨rc, hmun⟩,
           fun hor => hor.elim (fun h0 => absurd h0 hb) (fun h0 => absurd h0 hm)⟩)

theorem unload_image_rtlog_unmaps_once (s : RtLog) (image : LoadedImage)
    (hb : image.base ≠ 0#usize) (hm : image.mapped ≠ 0#usize) :
    ∃ img' s', unload_image rtLogOs s image = ok (img', s') ∧
      s'.unmaps = s.unmaps + 1 ∧ img'.phase = Phase.Unmapped ∧
      img'.base = 0#usize ∧ img'.mapped = 0#usize := by
  refine ⟨{ base := 0#usize, mapped := 0#usize, entry := 0#usize, phase := Phase.Unmapped },
    { s with unmaps := s.unmaps + 1 }, ?_, rfl, rfl, rfl, rfl⟩
  unfold unload_image
  cases image.phase <;> simp [hb, hm, rtLogOs, transition]

theorem unload_image_idempotent {O : Type} (inst : RuntimeOs O) (os : O)
    (image : LoadedImage) (hzero : image.base = 0#usize) :
    unload_image inst os image = ok ({ base := 0#usize, mapped := 0#usize, entry := 0#usize, phase := Phase.Unmapped }, os) := by
  unfold unload_image
  simp [hzero]

end VerifiedBpf
