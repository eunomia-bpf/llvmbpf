import VerifiedBpf.RuntimeLoaderProofs

open CoreModels Aeneas Aeneas.Std RustM WP
open CoreModels.core.option.Option
set_option maxHeartbeats 6000000

namespace VerifiedBpf

section SortDedupUsize
open llvmbpf_compiler

private def atU (xs : List Std.Usize) (i : Nat) : Nat :=
  (xs[i]?.map UScalar.val).getD 0

private theorem atU_of_lt {xs : List Std.Usize} {i : Nat} (h : i < xs.length) :
    atU xs i = (xs[i]'h).val := by
  simp [atU, List.getElem?_eq_getElem h]

private theorem vec_as_mut_slice_spec {T : Type} (v : CoreModels.alloc.vec.Vec T) :
    CoreModels.alloc.vec.Vec.as_mut_slice v ⦃ p =>
      p.1.val = v.val ∧ ∀ s, (p.2 s).val = s.val ⦄ := by
  unfold CoreModels.alloc.vec.Vec.as_mut_slice rust_primitives.sequence.seq_to_slice_mut
  simp only [bind_ok]
  exact (spec_ok _).mpr ⟨rfl, fun _ => rfl⟩

private theorem vec_deref_spec {T : Type} (v : CoreModels.alloc.vec.Vec T) :
    CoreModels.alloc.vec.Vec.Insts.CoreOpsDerefDerefSlice.deref v ⦃ s =>
      s.val = v.val ⦄ := by
  unfold CoreModels.alloc.vec.Vec.Insts.CoreOpsDerefDerefSlice.deref
    CoreModels.alloc.vec.Vec.as_slice rust_primitives.sequence.seq_to_slice
  exact (spec_ok _).mpr rfl

private theorem list_count_set {α : Type} [BEq α] [LawfulBEq α] :
    ∀ (l : List α) (i : Nat) (v x : α) (hi : i < l.length),
      (l.set i v).count x + (if l[i]'hi == x then 1 else 0) =
      l.count x + (if v == x then 1 else 0)
  | [], _, _, _, h => by simp at h
  | a :: tl, 0, v, x, _ => by
    simp [List.count_cons]
    omega
  | a :: tl, i + 1, v, x, h => by
    simp only [List.set_cons_succ, List.count_cons, List.getElem_cons_succ]
    have ih := list_count_set tl i v x (by simp at h; omega)
    omega

private theorem list_perm_swap_sets {α : Type} [DecidableEq α]
    (l : List α) (i j : Nat) (hi : i < l.length) (hj : j < l.length) :
    List.Perm ((l.set i (l[j]'hj)).set j (l[i]'hi)) l := by
  rw [List.perm_iff_count]
  intro x
  by_cases hij : i = j
  · subst hij
    have h2 : (l.set i (l[i]'hi)).set i (l[i]'hi) = l := by
      apply List.ext_getElem (by simp)
      intro k hk _
      by_cases hk' : k = i
      · subst hk'; simp
      · simp
    rw [h2]
  · have hlen1 : (l.set i (l[j]'hj)).length = l.length := by simp
    have h1 := list_count_set l i (l[j]'hj) x hi
    have h2 := list_count_set (l.set i (l[j]'hj)) j (l[i]'hi) x (by rw [hlen1]; exact hj)
    have hgetj : (l.set i (l[j]'hj))[j]'(by rw [hlen1]; exact hj) = l[j]'hj := by
      simp [List.getElem_set_ne hij]
    rw [hgetj] at h2
    omega

private theorem slice_swap_spec (s : Slice Std.Usize) (a b : Std.Usize)
    (ha : a.val < s.val.length) (hb : b.val < s.val.length) :
    CoreModels.core.slice.Slice.swap s a b ⦃ s' =>
      ∃ (hlen : s'.val.length = s.val.length),
        List.Perm s'.val s.val ∧
        (∀ k (hk : k < s.val.length),
          s'.val[k]'(by omega) =
            if k = b.val then s.val[a.val]'ha
            else if k = a.val then s.val[b.val]'hb
            else s.val[k]'hk) ⦄ := by
  unfold CoreModels.core.slice.Slice.swap rust_primitives.slice.slice_swap
  step as ⟨va, _, hva⟩
  step as ⟨vb, _, hvb⟩
  step as ⟨s1, _, hs1⟩
  step as ⟨s2, _, hs2⟩
  have heq : s2.val = (s.val.set a.val (s.val[b.val]'hb)).set b.val (s.val[a.val]'ha) := by
    rw [hs2, hs1, Slice.set_val_eq, Slice.set_val_eq, hva, hvb]
  refine ⟨by rw [heq]; simp, by rw [heq]; exact list_perm_swap_sets s.val a.val b.val ha hb, ?_⟩
  intro k hk
  simp only [heq]
  by_cases hkb : k = b.val
  · subst hkb; simp
  · by_cases hka : k = a.val
    · subst hka; simp [List.getElem_set_ne (Ne.symm hkb), hkb]
    · simp [List.getElem_set_ne (Ne.symm hkb), List.getElem_set_ne (Ne.symm hka), hkb, hka]

private theorem usize_ofNat_min_val (k : Nat) :
    (UScalar.mk (ty := .Usize) (BitVec.ofNat UScalarTy.Usize.numBits (min (UScalar.max .Usize) k))).val =
      min (UScalar.max .Usize) k := by
  change (BitVec.ofNat UScalarTy.Usize.numBits (min (UScalar.max .Usize) k)).toNat = _
  rw [BitVec.toNat_ofNat]
  apply Nat.mod_eq_of_lt
  have hmax : UScalar.max .Usize < 2 ^ UScalarTy.Usize.numBits := by
    have heq : UScalar.max .Usize = 2 ^ UScalarTy.Usize.numBits - 1 := by simp [UScalar.max]
    have hpow : 0 < 2 ^ UScalarTy.Usize.numBits := Nat.two_pow_pos _
    omega
  omega

private theorem sat_mul2_val (root end_ : Std.Usize) :
    CoreModels.core.num.Usize.saturating_mul root 2#usize ⦃ r =>
      (r.val < end_.val → r.val = 2 * root.val) ∧
      (r.val ≥ end_.val → 2 * root.val ≥ end_.val) ⦄ := by
  unfold CoreModels.core.num.Usize.saturating_mul rust_primitives.arithmetic.saturating_mul_usize
    CoreModels.usaturating_mul
  apply (spec_ok _).mpr
  have hval := usize_ofNat_min_val (root.val * (2#usize).val)
  have h2 : (2#usize).val = 2 := by decide
  have hend : end_.val ≤ UScalar.max .Usize := by
    have hb := end_.hBounds
    have heq : UScalar.max .Usize = 2 ^ UScalarTy.Usize.numBits - 1 := by simp [UScalar.max]
    omega
  rw [hval, h2]
  constructor <;> omega

private theorem sat_add1_val (x end_ : Std.Usize) :
    CoreModels.core.num.Usize.saturating_add x 1#usize ⦃ r =>
      (r.val < end_.val → r.val = x.val + 1) ∧
      (r.val ≥ end_.val → x.val + 1 ≥ end_.val) ⦄ := by
  unfold CoreModels.core.num.Usize.saturating_add rust_primitives.arithmetic.saturating_add_usize
    UScalar.saturating_add
  apply (spec_ok _).mpr
  have hval := usize_ofNat_min_val (x.val + (1#usize).val)
  have h1 : (1#usize).val = 1 := by decide
  have hend : end_.val ≤ UScalar.max .Usize := by
    have hb := end_.hBounds
    have heq : UScalar.max .Usize = 2 ^ UScalarTy.Usize.numBits - 1 := by simp [UScalar.max]
    omega
  rw [hval, h1]
  constructor <;> omega

private def MaxHeapRange (xs : List Std.Usize) (lo hi : Nat) : Prop :=
  ∀ i, lo ≤ i →
    (2 * i + 1 < hi → atU xs (2 * i + 1) ≤ atU xs i) ∧
    (2 * i + 2 < hi → atU xs (2 * i + 2) ≤ atU xs i)

private def HeapExcept (xs : List Std.Usize) (lo hi hole : Nat) : Prop :=
  ∀ i, lo ≤ i → i ≠ hole →
    (2 * i + 1 < hi → atU xs (2 * i + 1) ≤ atU xs i) ∧
    (2 * i + 2 < hi → atU xs (2 * i + 2) ≤ atU xs i)

private def GrandParentOk (xs : List Std.Usize) (lo hi hole : Nat) : Prop :=
  lo < hole →
    (2 * hole + 1 < hi → atU xs (2 * hole + 1) ≤ atU xs ((hole - 1) / 2)) ∧
    (2 * hole + 2 < hi → atU xs (2 * hole + 2) ≤ atU xs ((hole - 1) / 2))

private theorem sift_down_usize_loop_spec (lo : Nat) (end_ : Std.Usize) :
    ∀ k (list : Slice Std.Usize) (root : Std.Usize) (done1 : Bool),
      end_.val ≤ list.val.length →
      lo ≤ root.val →
      root.val < end_.val →
      end_.val - root.val ≤ k →
      (done1 = false → HeapExcept list.val lo end_.val root.val ∧ GrandParentOk list.val lo end_.val root.val) →
      (done1 = true → MaxHeapRange list.val lo end_.val) →
      ir_emit.sift_down_usize_loop list root end_ done1 ⦃ out =>
        out.val.length = list.val.length ∧
        List.Perm out.val list.val ∧
        MaxHeapRange out.val lo end_.val ∧
        (∀ j, end_.val ≤ j → j < list.val.length → atU out.val j = atU list.val j) ⦄ := by
  intro k
  induction k with
  | zero =>
    intro list root done1 hend hlo hlt hk hf ht
    omega
  | succ k ih =>
    intro list root done1 hend hlo hlt hk hf ht
    unfold ir_emit.sift_down_usize_loop
    rw [loop.eq_def]
    cases done1 with
    | true =>
      simp [ir_emit.sift_down_usize_loop.body, ht rfl]
    | false =>
      have ⟨hex, hgp⟩ := hf rfl
      have hbody : ir_emit.sift_down_usize_loop.body end_ list root false ⦃ cf =>
          (cf = .done list ∧ MaxHeapRange list.val lo end_.val) ∨
          (∃ list1 root1 done2,
            cf = .cont (list1, root1, done2) ∧
            list1.val.length = list.val.length ∧
            List.Perm list1.val list.val ∧
            lo ≤ root1.val ∧ root1.val < end_.val ∧
            (∀ j, end_.val ≤ j → j < list.val.length → atU list1.val j = atU list.val j) ∧
            (done2 = true → MaxHeapRange list1.val lo end_.val) ∧
            (done2 = false →
              end_.val - root1.val ≤ k ∧
              HeapExcept list1.val lo end_.val root1.val ∧
              GrandParentOk list1.val lo end_.val root1.val)) ⦄ := by
        unfold ir_emit.sift_down_usize_loop.body
        simp only [Bool.false_eq_true, ite_false]
        apply spec_bind (sat_mul2_val root end_)
        intro mul2 ⟨hm2_lt, hm2_ge⟩
        apply spec_bind (sat_add1_val mul2 end_)
        intro left ⟨hl_lt, hl_ge⟩
        by_cases hge : left ≥ end_
        · simp only [hge, ite_true]
          apply (spec_ok _).mpr
          right
          refine ⟨list, root, true, rfl, rfl, List.Perm.refl _, hlo, hlt,
            (fun _ _ _ => rfl), ?_, (fun hc => by cases hc)⟩
          intro _ i hi
          by_cases hir : i = root.val
          · subst hir
            have h1 : mul2.val + 1 ≥ end_.val := hl_ge (by scalar_tac)
            have hge' : 2 * root.val + 1 ≥ end_.val := by
              by_cases hmlt : mul2.val < end_.val
              · have := hm2_lt hmlt; omega
              · have := hm2_ge (by omega); omega
            exact ⟨fun h1' => by omega, fun h2' => by omega⟩
          · exact hex i hi hir
        · have hl_end : left.val < end_.val := by scalar_tac
          have hl_m : left.val = mul2.val + 1 := hl_lt hl_end
          have hm2_v : mul2.val = 2 * root.val := hm2_lt (by omega)
          have hl_val : left.val = 2 * root.val + 1 := by omega
          have hl_in : left.val < list.val.length := by omega
          simp only [hge, ite_false]
          apply spec_bind (sat_add1_val left end_)
          intro right ⟨hr_lt, hr_ge⟩
          step as ⟨vroot, _, hvroot⟩
          step as ⟨vleft, _, hvleft⟩
          have h1_lt_def : (if vroot < vleft then ok left else ok root) ⦃ lg =>
              (lg = left ∨ lg = root) ∧
              lg.val < end_.val ∧
              atU list.val root.val ≤ atU list.val lg.val ∧
              atU list.val left.val ≤ atU list.val lg.val ⦄ := by
            by_cases hcmp : vroot < vleft
            · simp only [hcmp, ite_true]
              apply (spec_ok _).mpr
              have hltv : atU list.val root.val < atU list.val left.val := by
                rw [atU_of_lt (by omega), atU_of_lt hl_in, ← hvroot, ← hvleft]; scalar_tac
              exact ⟨Or.inl rfl, hl_end, by omega, Nat.le_refl _⟩
            · simp only [hcmp, ite_false]
              apply (spec_ok _).mpr
              have hlev : atU list.val left.val ≤ atU list.val root.val := by
                rw [atU_of_lt hl_in, atU_of_lt (by omega), ← hvroot, ← hvleft]; scalar_tac
              exact ⟨Or.inr rfl, hlt, Nat.le_refl _, hlev⟩
          apply spec_bind h1_lt_def
          intro largest ⟨hlg_or, hlg_end, hlg_ge_r, hlg_ge_l⟩
          have h2_lt_def : (if right < end_ then do
                let i3 ← Slice.index_usize list largest
                let i4 ← Slice.index_usize list right
                if i3 < i4 then ok right else ok largest
              else ok largest) ⦃ lg1 =>
              lg1.val < end_.val ∧
              atU list.val root.val ≤ atU list.val lg1.val ∧
              atU list.val left.val ≤ atU list.val lg1.val ∧
              (2 * root.val + 2 < end_.val → atU list.val (2 * root.val + 2) ≤ atU list.val lg1.val) ∧
              (lg1 ≠ root → lg1.val = 2 * root.val + 1 ∨ lg1.val = 2 * root.val + 2) ⦄ := by
            by_cases hrend : right < end_
            · have hr_end : right.val < end_.val := by scalar_tac
              have hr_val : right.val = 2 * root.val + 2 := by
                have := hr_lt hr_end; omega
              have hr_in : right.val < list.val.length := by omega
              simp only [hrend, ite_true]
              step as ⟨vlg, _, hvlg⟩
              step as ⟨vright, _, hvright⟩
              by_cases hcmp2 : vlg < vright
              · simp only [hcmp2, ite_true]
                apply (spec_ok _).mpr
                have hlt2 : atU list.val largest.val < atU list.val right.val := by
                  rw [atU_of_lt (by omega), atU_of_lt hr_in, ← hvlg, ← hvright]; scalar_tac
                refine ⟨hr_end, by omega, by omega,
                  fun _ => by rw [← hr_val], fun _ => Or.inr hr_val⟩
              · simp only [hcmp2, ite_false]
                apply (spec_ok _).mpr
                have hle2 : atU list.val right.val ≤ atU list.val largest.val := by
                  rw [atU_of_lt hr_in, atU_of_lt (by omega), ← hvlg, ← hvright]; scalar_tac
                refine ⟨hlg_end, hlg_ge_r, hlg_ge_l, fun _ => by rw [← hr_val]; exact hle2, fun hne => ?_⟩
                rcases hlg_or with rfl | rfl
                · exact Or.inl hl_val
                · exact absurd rfl hne
            · have hr_ge' : 2 * root.val + 2 ≥ end_.val := by
                have := hr_ge (by scalar_tac); omega
              simp only [hrend, ite_false]
              apply (spec_ok _).mpr
              refine ⟨hlg_end, hlg_ge_r, hlg_ge_l, fun h2 => by omega, fun hne => ?_⟩
              rcases hlg_or with rfl | rfl
              · exact Or.inl hl_val
              · exact absurd rfl hne
          apply spec_bind h2_lt_def
          intro largest1 ⟨hlg1_end, hlg1_ge_r, hlg1_ge_l, hlg1_ge_ri, hlg1_child⟩
          by_cases hdone : largest1 = root
          · simp only [hdone, ite_true]
            apply (spec_ok _).mpr
            right
            subst largest1
            refine ⟨list, root, true, rfl, rfl, List.Perm.refl _, hlo, hlt,
              (fun _ _ _ => rfl), ?_, (fun hc => by cases hc)⟩
            intro _ i hi
            by_cases hir : i = root.val
            · subst hir
              exact ⟨fun _ => by rw [← hl_val]; exact hlg1_ge_l, hlg1_ge_ri⟩
            · exact hex i hi hir
          · simp only [hdone, ite_false]
            have hchild := hlg1_child hdone
            have hlg1_gt : root.val < largest1.val := by omega
            apply spec_bind (slice_swap_spec list root largest1 (by omega) (by omega))
            intro list1 ⟨hlen1, hperm1, hget1⟩
            apply (spec_ok _).mpr
            right
            have hatU1 : ∀ p, p < list.val.length →
                atU list1.val p =
                  if p = largest1.val then atU list.val root.val
                  else if p = root.val then atU list.val largest1.val
                  else atU list.val p := by
              intro p hp
              rw [atU_of_lt (by omega), hget1 p hp]
              by_cases hpb : p = largest1.val
              · subst hpb; simp only [ite_true]; exact (atU_of_lt (by omega)).symm
              · by_cases hpa : p = root.val
                · subst hpa; simp only [hpb, ite_false, ite_true]; exact (atU_of_lt (by omega)).symm
                · simp only [hpb, hpa, ite_false]; exact (atU_of_lt hp).symm
            refine ⟨list1, largest1, false, rfl, hlen1, hperm1, by omega, hlg1_end, ?_,
              (fun hc => by cases hc), ?_⟩
            · intro j hj1 hj2
              rw [hatU1 j hj2]
              have hne1 : j ≠ largest1.val := by omega
              have hne2 : j ≠ root.val := by omega
              simp [hne1, hne2]
            · intro _
              refine ⟨by omega, ?_, ?_⟩
              · intro i hi hine
                by_cases hir : i = root.val
                · subst hir
                  constructor
                  · intro h21
                    rw [hatU1 (2 * root.val + 1) (by omega), hatU1 root.val (by omega)]
                    have hne_r : root.val ≠ largest1.val := by omega
                    simp only [hne_r, ite_false, ite_true]
                    by_cases h21l : 2 * root.val + 1 = largest1.val
                    · simp [h21l]; exact hlg1_ge_r
                    · have h21r : 2 * root.val + 1 ≠ root.val := by omega
                      simp [h21l, h21r]; rw [← hl_val]; exact hlg1_ge_l
                  · intro h22
                    rw [hatU1 (2 * root.val + 2) (by omega), hatU1 root.val (by omega)]
                    have hne_r : root.val ≠ largest1.val := by omega
                    simp only [hne_r, ite_false, ite_true]
                    by_cases h22l : 2 * root.val + 2 = largest1.val
                    · simp [h22l]; exact hlg1_ge_r
                    · have h22r : 2 * root.val + 2 ≠ root.val := by omega
                      simp [h22l, h22r]; exact hlg1_ge_ri h22
                · constructor
                  · intro h21
                    have h21_ne_lg : 2 * i + 1 ≠ largest1.val := by omega
                    have h21_ok := (hex i hi hir).1 h21
                    rw [hatU1 (2 * i + 1) (by omega), hatU1 i (by omega)]
                    simp only [hine, hir, h21_ne_lg, ite_false]
                    by_cases h21r : 2 * i + 1 = root.val
                    · simp only [h21r, ite_true]
                      have hpar : (root.val - 1) / 2 = i := by omega
                      have hgp' := hgp (by omega)
                      rcases hchild with hc1 | hc2
                      · rw [hc1, ← hpar]; exact hgp'.1 (by omega)
                      · rw [hc2, ← hpar]; exact hgp'.2 (by omega)
                    · simp [h21r, h21_ok]
                  · intro h22
                    have h22_ne_lg : 2 * i + 2 ≠ largest1.val := by omega
                    have h22_ok := (hex i hi hir).2 h22
                    rw [hatU1 (2 * i + 2) (by omega), hatU1 i (by omega)]
                    simp only [hine, hir, h22_ne_lg, ite_false]
                    by_cases h22r : 2 * i + 2 = root.val
                    · simp only [h22r, ite_true]
                      have hpar : (root.val - 1) / 2 = i := by omega
                      have hgp' := hgp (by omega)
                      rcases hchild with hc1 | hc2
                      · rw [hc1, ← hpar]; exact hgp'.1 (by omega)
                      · rw [hc2, ← hpar]; exact hgp'.2 (by omega)
                    · simp [h22r, h22_ok]
              · intro _
                have hpar : (largest1.val - 1) / 2 = root.val := by omega
                rw [hpar]
                have hex_lg := hex largest1.val (by omega) (by omega)
                have hne_r : root.val ≠ largest1.val := by omega
                constructor
                · intro h21
                  rw [hatU1 (2 * largest1.val + 1) (by omega), hatU1 root.val (by omega)]
                  have h1 : 2 * largest1.val + 1 ≠ largest1.val := by omega
                  have h2 : 2 * largest1.val + 1 ≠ root.val := by omega
                  simp [hne_r, h1, h2]
                  exact hex_lg.1 h21
                · intro h22
                  rw [hatU1 (2 * largest1.val + 2) (by omega), hatU1 root.val (by omega)]
                  have h1 : 2 * largest1.val + 2 ≠ largest1.val := by omega
                  have h2 : 2 * largest1.val + 2 ≠ root.val := by omega
                  simp [hne_r, h1, h2]
                  exact hex_lg.2 h22
      apply spec_bind hbody
      intro cf hcf
      rcases hcf with ⟨rfl, hmh⟩ | ⟨list1, root1, done2, rfl, hlen1, hperm1, hlo1, hlt1, hfix1, hdt, hdf⟩
      · simp [hmh]
      · dsimp only
        cases done2 with
        | true =>
          rw [loop.eq_def]
          simp [ir_emit.sift_down_usize_loop.body, hlen1, hperm1, hdt rfl]
          exact hfix1
        | false =>
          have ⟨hk1, hex1, hgp1⟩ := hdf rfl
          apply spec_mono (ih list1 root1 false (by omega) hlo1 hlt1 hk1 (fun _ => ⟨hex1, hgp1⟩) (fun hc => by cases hc))
          intro out ⟨hlen2, hperm2, hmh2, hfix2⟩
          exact ⟨hlen2.trans hlen1, hperm2.trans hperm1, hmh2,
            fun j hj1 hj2 => (hfix2 j hj1 (by omega)).trans (hfix1 j hj1 hj2)⟩

private theorem sift_down_usize_spec (lo : Nat) (list : Slice Std.Usize) (root end_ : Std.Usize)
    (hend : end_.val ≤ list.val.length) (hlo : lo ≤ root.val) (hlt : root.val < end_.val)
    (hex : HeapExcept list.val lo end_.val root.val)
    (hgp : GrandParentOk list.val lo end_.val root.val) :
    ir_emit.sift_down_usize list root end_ ⦃ out =>
      out.val.length = list.val.length ∧
      List.Perm out.val list.val ∧
      MaxHeapRange out.val lo end_.val ∧
      (∀ j, end_.val ≤ j → j < list.val.length → atU out.val j = atU list.val j) ⦄ := by
  unfold ir_emit.sift_down_usize
  exact sift_down_usize_loop_spec lo end_ (end_.val - root.val) list root false hend hlo hlt
    (Nat.le_refl _) (fun _ => ⟨hex, hgp⟩) (fun hc => by cases hc)

private theorem max_heap_root_ge (xs : List Std.Usize) (hi : Nat) (hmh : MaxHeapRange xs 0 hi) :
    ∀ i, i < hi → atU xs i ≤ atU xs 0 := by
  intro i
  induction i using Nat.strong_induction_on with
  | ind i ih =>
    intro hi_lt
    cases i with
    | zero => exact Nat.le_refl _
    | succ i' =>
      let p := i' / 2
      have hp_lt : p < i' + 1 := by omega
      have hpar := ih p hp_lt (by omega)
      have hnode := hmh p (Nat.zero_le _)
      by_cases hmod : i' % 2 = 0
      · have heq : 2 * p + 1 = i' + 1 := by omega
        have hstep := hnode.1 (by omega)
        rw [heq] at hstep
        omega
      · have heq : 2 * p + 2 = i' + 1 := by omega
        have hstep := hnode.2 (by omega)
        rw [heq] at hstep
        omega

private theorem sort_dedup_usize_loop0_spec (n : Std.Usize) :
    ∀ k (list : CoreModels.alloc.vec.Vec Std.Usize) (start : Std.Usize),
      list.val.length = n.val →
      start.val ≤ n.val →
      start.val = k →
      MaxHeapRange list.val start.val n.val →
      ir_emit.sort_dedup_usize_loop0 list n start ⦃ out =>
        out.val.length = n.val ∧
        List.Perm out.val list.val ∧
        MaxHeapRange out.val 0 n.val ⦄ := by
  intro k
  induction k with
  | zero =>
    intro list start hlen hle hk hmh
    unfold ir_emit.sort_dedup_usize_loop0
    rw [loop.eq_def]
    have hz : ¬ (start > 0#usize) := by scalar_tac
    simp only [ir_emit.sort_dedup_usize_loop0.body, hz, ite_false, bind_ok]
    apply (spec_ok _).mpr
    exact ⟨hlen, List.Perm.refl _, by rwa [hk] at hmh⟩
  | succ k ih =>
    intro list start hlen hle hk hmh
    unfold ir_emit.sort_dedup_usize_loop0
    rw [loop.eq_def]
    have hgt : start > 0#usize := by scalar_tac
    have hbody : ir_emit.sort_dedup_usize_loop0.body n list start ⦃ cf =>
        ∃ list1 start1, cf = .cont (list1, start1) ∧
          start1.val = k ∧ list1.val.length = n.val ∧
          List.Perm list1.val list.val ∧ MaxHeapRange list1.val k n.val ⦄ := by
      unfold ir_emit.sort_dedup_usize_loop0.body
      simp only [hgt, ite_true]
      step as ⟨start1, hstart1⟩
      apply spec_bind (vec_as_mut_slice_spec list)
      rintro ⟨s, back⟩ ⟨hs, hback⟩
      dsimp only at hs hback
      have hex : HeapExcept s.val start1.val n.val start1.val := by
        rw [hs]; intro i hi hne; exact hmh i (by omega)
      have hgp : GrandParentOk s.val start1.val n.val start1.val := by
        intro hlt; omega
      apply spec_bind (sift_down_usize_spec start1.val s start1 n (by rw [hs]; omega) (Nat.le_refl _) (by omega) hex hgp)
      intro s1 ⟨hlen1, hperm1, hmh1, _⟩
      apply (spec_ok _).mpr
      refine ⟨back s1, start1, rfl, by omega, ?_, ?_, ?_⟩
      · rw [hback, hlen1, hs, hlen]
      · rw [hback, ← hs]; exact hperm1
      · rw [hback]; rwa [show start1.val = k by omega] at hmh1
    apply spec_bind hbody
    rintro _ ⟨list1, start1, rfl, hs1, hlen1, hperm1, hmh1⟩
    apply spec_mono (ih list1 start1 hlen1 (by omega) hs1 (by rwa [hs1]))
    intro out ⟨hl2, hp2, hm2⟩
    exact ⟨hl2, hp2.trans hperm1, hm2⟩

private theorem perm_take_of_drop_eq {α : Type} [DecidableEq α] {a b : List α} {m : Nat}
    (hp : List.Perm a b) (hd : a.drop m = b.drop m) :
    List.Perm (a.take m) (b.take m) := by
  rw [List.perm_iff_count]
  intro x
  have h1 : (a.take m ++ a.drop m).count x = (b.take m ++ b.drop m).count x := by
    rw [List.take_append_drop, List.take_append_drop]
    exact List.perm_iff_count.mp hp x
  simp only [List.count_append, hd] at h1
  omega

private theorem sort_dedup_usize_loop1_spec (n : Std.Usize) :
    ∀ k (list : CoreModels.alloc.vec.Vec Std.Usize) (end_ : Std.Usize),
      list.val.length = n.val →
      1 ≤ end_.val →
      end_.val ≤ n.val →
      end_.val - 1 = k →
      MaxHeapRange list.val 0 end_.val →
      (∀ i j, end_.val ≤ i → i ≤ j → j < n.val → atU list.val i ≤ atU list.val j) →
      (∀ i j, i < end_.val → end_.val ≤ j → j < n.val → atU list.val i ≤ atU list.val j) →
      ir_emit.sort_dedup_usize_loop1 list end_ ⦃ out =>
        out.val.length = n.val ∧
        List.Perm out.val list.val ∧
        (∀ i j, i ≤ j → j < n.val → atU out.val i ≤ atU out.val j) ⦄ := by
  intro k
  induction k with
  | zero =>
    intro list end_ hlen h1 hle hk _ hsort hpart
    unfold ir_emit.sort_dedup_usize_loop1
    rw [loop.eq_def]
    have hng : ¬ (end_ > 1#usize) := by scalar_tac
    simp only [ir_emit.sort_dedup_usize_loop1.body, hng, ite_false, bind_ok]
    apply (spec_ok _).mpr
    refine ⟨hlen, List.Perm.refl _, fun i j hij hj => ?_⟩
    by_cases hi0 : i = 0
    · by_cases hj0 : j = 0
      · subst hi0 hj0; exact Nat.le_refl _
      · exact hpart i j (by omega) (by omega) hj
    · exact hsort i j (by omega) hij hj
  | succ k ih =>
    intro list end_ hlen h1 hle hk hmh hsort hpart
    unfold ir_emit.sort_dedup_usize_loop1
    rw [loop.eq_def]
    have hgt : end_ > 1#usize := by scalar_tac
    have hbody : ir_emit.sort_dedup_usize_loop1.body list end_ ⦃ cf =>
        ∃ list2 end1, cf = .cont (list2, end1) ∧
          end1.val = end_.val - 1 ∧
          list2.val.length = n.val ∧
          List.Perm list2.val list.val ∧
          MaxHeapRange list2.val 0 end1.val ∧
          (∀ i j, end1.val ≤ i → i ≤ j → j < n.val → atU list2.val i ≤ atU list2.val j) ∧
          (∀ i j, i < end1.val → end1.val ≤ j → j < n.val → atU list2.val i ≤ atU list2.val j) ⦄ := by
      unfold ir_emit.sort_dedup_usize_loop1.body
      simp only [hgt, ite_true]
      step as ⟨end1, hend1⟩
      apply spec_bind (vec_as_mut_slice_spec list)
      rintro ⟨s0, back0⟩ ⟨hs0, hback0⟩
      dsimp only at hs0 hback0
      have h0val : (0#usize).val = 0 := rfl
      apply spec_bind (slice_swap_spec s0 0#usize end1 (by rw [hs0]; omega) (by rw [hs0]; omega))
      intro s1 ⟨hs1len, hs1perm, hs1get⟩
      apply spec_bind (vec_as_mut_slice_spec (back0 s1))
      rintro ⟨s2, back2⟩ ⟨hs2, hback2⟩
      dsimp only at hs2 hback2
      have hs2_eq : s2.val = s1.val := hs2.trans (hback0 s1)
      have hs1len' : s1.val.length = n.val := by rw [hs1len, hs0, hlen]
      have hs1perm' : List.Perm s1.val list.val := by rw [← hs0]; exact hs1perm
      have hatS1 : ∀ p, p < n.val →
          atU s1.val p =
            if p = end1.val then atU list.val 0
            else if p = 0 then atU list.val end1.val
            else atU list.val p := by
        intro p hp
        have hp0 : p < s0.val.length := by rw [hs0]; omega
        rw [atU_of_lt (by omega), hs1get p hp0]
        by_cases hpe : p = end1.val
        · subst hpe; simp only [ite_true, h0val]
          rw [atU_of_lt (by omega)]; simp only [hs0]
        · by_cases hpz : p = 0
          · subst hpz; simp only [hpe, h0val, ite_false, ite_true]
            rw [atU_of_lt (by omega)]; simp only [hs0]
          · simp only [hpe, hpz, h0val, ite_false]
            rw [atU_of_lt (by omega)]; simp only [hs0]
      have hrootMax : ∀ p, p < end_.val → atU list.val p ≤ atU list.val 0 :=
        max_heap_root_ge list.val end_.val hmh
      have hex1 : HeapExcept s2.val 0 end1.val 0 := by
        rw [hs2_eq]
        intro i _ hne0
        have hnode := hmh i (Nat.zero_le _)
        constructor
        · intro h21
          rw [hatS1 (2 * i + 1) (by omega), hatS1 i (by omega)]
          have h1' : 2 * i + 1 ≠ end1.val := by omega
          have h3' : i ≠ end1.val := by omega
          simp [h1', h3', hne0]
          exact hnode.1 (by omega)
        · intro h22
          rw [hatS1 (2 * i + 2) (by omega), hatS1 i (by omega)]
          have h1' : 2 * i + 2 ≠ end1.val := by omega
          have h3' : i ≠ end1.val := by omega
          simp [h1', h3', hne0]
          exact hnode.2 (by omega)
      have hgp1 : GrandParentOk s2.val 0 end1.val 0 := fun hlt => by omega
      apply spec_bind (sift_down_usize_spec 0 s2 0#usize end1 (by rw [hs2_eq]; omega) (Nat.zero_le _) (by rw [h0val]; omega) hex1 hgp1)
      intro s3 ⟨hs3len, hs3perm, hs3mh, hs3fix⟩
      apply (spec_ok _).mpr
      have hs3len' : s3.val.length = n.val := by rw [hs3len, hs2_eq, hs1len']
      have hs3perm1 : List.Perm s3.val s1.val := by rw [← hs2_eq]; exact hs3perm
      have hs3fix1 : ∀ j, end1.val ≤ j → j < n.val → atU s3.val j = atU s1.val j := by
        intro j hj1 hj2
        have := hs3fix j hj1 (by rw [hs2_eq]; omega)
        rwa [hs2_eq] at this
      have hfix_ge : ∀ j, end1.val ≤ j → j < n.val →
          atU s3.val j = if j = end1.val then atU list.val 0 else atU list.val j := by
        intro j hj1 hj2
        rw [hs3fix1 j hj1 hj2, hatS1 j hj2]
        by_cases hje : j = end1.val
        · simp [hje]
        · have hj0 : j ≠ 0 := by omega
          simp [hje, hj0]
      have htake_perm : List.Perm (s3.val.take end1.val) (s1.val.take end1.val) := by
        apply perm_take_of_drop_eq hs3perm1
        apply List.ext_getElem (by simp [hs3len', hs1len'])
        intro t ht _
        simp only [List.getElem_drop]
        have hidx : end1.val + t < n.val := by simp [hs3len'] at ht; omega
        have hfeq := hs3fix1 (end1.val + t) (by omega) hidx
        rw [atU_of_lt (by omega), atU_of_lt (by omega)] at hfeq
        exact UScalar.eq_of_val_eq hfeq
      have hle_max' : ∀ p, p < end1.val → atU s3.val p ≤ atU list.val 0 := by
        intro p hp
        have hmem : (s3.val[p]'(by omega)) ∈ s3.val.take end1.val := by
          have : (s3.val.take end1.val)[p]'(by simp [hs3len']; omega) = s3.val[p]'(by omega) := List.getElem_take
          rw [← this]; exact List.getElem_mem _
        have hmem1 : (s3.val[p]'(by omega)) ∈ s1.val.take end1.val := htake_perm.subset hmem
        obtain ⟨q, hq, hqeq⟩ := List.getElem_of_mem hmem1
        have hqlt : q < end1.val := by simp at hq; omega
        rw [List.getElem_take] at hqeq
        have hval : atU s3.val p = atU s1.val q := by
          rw [atU_of_lt (by omega), atU_of_lt (by omega), ← hqeq]
        rw [hval, hatS1 q (by omega)]
        have hqne : q ≠ end1.val := by omega
        simp only [hqne, ite_false]
        split_ifs
        · exact hrootMax end1.val (by omega)
        · exact hrootMax q (by omega)
      refine ⟨back2 s3, end1, rfl, by omega, ?_, ?_, ?_, ?_, ?_⟩
      · rw [hback2]; exact hs3len'
      · rw [hback2]; exact hs3perm1.trans hs1perm'
      · rw [hback2]; exact hs3mh
      · intro i j hi hij hj
        rw [hback2, hfix_ge i hi (by omega), hfix_ge j (by omega) hj]
        by_cases hie : i = end1.val
        · by_cases hje : j = end1.val
          · simp [hie, hje]
          · simp [hie, hje]; exact hpart 0 j (by omega) (by omega) hj
        · have hje : j ≠ end1.val := by omega
          simp [hie, hje]; exact hsort i j (by omega) hij hj
      · intro i j hi hj1 hj2
        rw [hback2, hfix_ge j hj1 hj2]
        have h1' := hle_max' i hi
        by_cases hje : j = end1.val
        · simp [hje]; exact h1'
        · simp [hje]; have h2' := hpart 0 j (by omega) (by omega) hj2; omega
    apply spec_bind hbody
    rintro _ ⟨list2, end1, rfl, he1, hlen2, hperm2, hmh2, hsort2, hpart2⟩
    apply spec_mono (ih list2 end1 hlen2 (by omega) (by omega) (by omega) hmh2 hsort2 hpart2)
    intro out ⟨hl3, hp3, hs3⟩
    exact ⟨hl3, hp3.trans hperm2, hs3⟩

private theorem vec_index_usize_spec (list : CoreModels.alloc.vec.Vec Std.Usize) (idx : Std.Usize)
    (hlt : idx.val < list.val.length) :
    CoreModels.alloc.vec.Vec.Insts.CoreOpsIndexIndex.index
      (CoreModels.core.Usize.Insts.CoreSliceIndexSliceIndexSliceT Std.Usize) list idx
    ⦃ v => v = list.val[idx.val]'hlt ⦄ := by
  unfold CoreModels.alloc.vec.Vec.Insts.CoreOpsIndexIndex.index
    CoreModels.core.Slice.Insts.CoreOpsIndexIndex.index
    CoreModels.core.Usize.Insts.CoreSliceIndexSliceIndexSliceT
  dsimp only
  apply spec_bind (vec_deref_spec list)
  intro s hs
  have hslt : idx.val < s.val.length := by rw [hs]; exact hlt
  have hget : CoreModels.core.Usize.Insts.CoreSliceIndexSliceIndexSliceT.get idx s ⦃ o =>
      o = CoreModels.core.option.Option.Some (s.val[idx.val]'hslt) ⦄ := by
    unfold CoreModels.core.Usize.Insts.CoreSliceIndexSliceIndexSliceT.get
      rust_primitives.slice.slice_length rust_primitives.slice.slice_index
    have hcmp : idx < Slice.len s := by scalar_tac
    simp only [bind_ok, hcmp, ite_true]
    step as ⟨v, _, hv⟩
    exact congrArg CoreModels.core.option.Option.Some hv
  apply spec_bind hget
  rintro _ rfl
  apply (spec_ok _).mpr
  simp only [hs]

private theorem sort_dedup_usize_loop2_spec (sorted : List Std.Usize) (n : Std.Usize)
    (hn : sorted.length = n.val)
    (hsorted : ∀ i j, i ≤ j → j < n.val → atU sorted i ≤ atU sorted j) :
    ∀ k (list : CoreModels.alloc.vec.Vec Std.Usize) (write read : Std.Usize),
      list.val.length = n.val →
      1 ≤ write.val → write.val ≤ read.val → read.val ≤ n.val →
      n.val - read.val = k →
      (∀ j, read.val ≤ j → j < n.val → list.val[j]? = sorted[j]?) →
      (∀ i j, i < j → j < write.val → atU list.val i < atU list.val j) →
      atU list.val (write.val - 1) = atU sorted (read.val - 1) →
      (∀ x, (∃ i < write.val, list.val[i]? = some x) ↔ (∃ j < read.val, sorted[j]? = some x)) →
      ir_emit.sort_dedup_usize_loop2 list n write read ⦃ res =>
        let (out, w) := res
        out.val.length = n.val ∧
        1 ≤ w.val ∧ w.val ≤ n.val ∧
        (∀ i j, i < j → j < w.val → atU out.val i < atU out.val j) ∧
        (∀ x, (∃ i < w.val, out.val[i]? = some x) ↔ x ∈ sorted) ⦄ := by
  intro k
  induction k with
  | zero =>
    intro list write read hlen h1 hwr hrn hk _ hstrict _ hmem
    unfold ir_emit.sort_dedup_usize_loop2
    rw [loop.eq_def]
    have hge : ¬ (read < n) := by scalar_tac
    simp only [ir_emit.sort_dedup_usize_loop2.body, hge, ite_false, bind_ok]
    apply (spec_ok _).mpr
    dsimp only
    refine ⟨hlen, h1, by omega, hstrict, fun x => ?_⟩
    rw [hmem x]
    constructor
    · rintro ⟨j, hj, hget⟩
      have hj' : j < sorted.length := by omega
      rw [List.getElem?_eq_getElem hj'] at hget
      cases hget
      exact List.getElem_mem _
    · intro hx
      obtain ⟨j, hj, rfl⟩ := List.getElem_of_mem hx
      exact ⟨j, by omega, List.getElem?_eq_getElem hj⟩
  | succ k ih =>
    intro list write read hlen h1 hwr hrn hk hsuf hstrict hlast hmem
    unfold ir_emit.sort_dedup_usize_loop2
    rw [loop.eq_def]
    have hlt : read < n := by scalar_tac
    have hbody : ir_emit.sort_dedup_usize_loop2.body n list write read ⦃ cf =>
        ∃ list1 write1 read1, cf = .cont (list1, write1, read1) ∧
          list1.val.length = n.val ∧
          1 ≤ write1.val ∧ write1.val ≤ read1.val ∧ read1.val = read.val + 1 ∧
          (∀ j, read1.val ≤ j → j < n.val → list1.val[j]? = sorted[j]?) ∧
          (∀ i j, i < j → j < write1.val → atU list1.val i < atU list1.val j) ∧
          atU list1.val (write1.val - 1) = atU sorted (read1.val - 1) ∧
          (∀ x, (∃ i < write1.val, list1.val[i]? = some x) ↔ (∃ j < read1.val, sorted[j]? = some x)) ⦄ := by
      unfold ir_emit.sort_dedup_usize_loop2.body
      simp only [hlt, ite_true]
      apply spec_bind (vec_index_usize_spec list read (by omega))
      intro vr hvr
      step as ⟨wm1, hwm1⟩
      apply spec_bind (vec_index_usize_spec list wm1 (by omega))
      intro vw hvw
      have hvr_eq : vr = sorted[read.val]'(by omega) := by
        have hs := hsuf read.val (Nat.le_refl _) (by omega)
        rw [List.getElem?_eq_getElem (by omega), List.getElem?_eq_getElem (by omega)] at hs
        rw [hvr]; exact Option.some.inj hs
      have hvw_val : vw.val = atU sorted (read.val - 1) := by
        rw [hvw, ← atU_of_lt (by omega), show wm1.val = write.val - 1 by omega, hlast]
      have hle_sr : vw.val ≤ vr.val := by
        rw [hvw_val, hvr_eq, ← atU_of_lt (by omega)]
        exact hsorted (read.val - 1) read.val (by omega) (by omega)
      by_cases hneq : vr = vw
      · simp only [hneq, bne_self_eq_false, Bool.false_eq_true, ite_false, bind_ok]
        step as ⟨read1, hread1⟩
        refine ⟨list, write, read1, rfl, hlen, h1, by omega, by omega,
          fun j hj1 hj2 => hsuf j (by omega) hj2, hstrict, ?_, ?_⟩
        · rw [show read1.val - 1 = read.val by omega, hlast, ← hvw_val, ← hneq, hvr_eq, atU_of_lt (by omega)]
        · intro x
          rw [hmem x]
          constructor
          · rintro ⟨j, hj, hget⟩; exact ⟨j, by omega, hget⟩
          · rintro ⟨j, hj, hget⟩
            by_cases hjr : j < read.val
            · exact ⟨j, hjr, hget⟩
            · have hjeq : j = read.val := by omega
              subst hjeq
              rw [List.getElem?_eq_getElem (by omega)] at hget
              have hx : x = vr := (Option.some.inj hget).symm.trans hvr_eq.symm
              rw [hx, hneq]
              have hwm1' : write.val - 1 = wm1.val := by omega
              exact (hmem vw).mp ⟨write.val - 1, by omega, by
                rw [hwm1', List.getElem?_eq_getElem (by omega), ← hvw]⟩
      · have hbne : (vr != vw) = true := bne_iff_ne.mpr hneq
        have hlt_sr : vw.val < vr.val := by
          have : vr.val ≠ vw.val := fun heq => hneq (UScalar.eq_of_val_eq heq)
          omega
        simp only [hbne, ite_true]
        have hswap_step : (if write != read then do
              let (s, back) ← CoreModels.alloc.vec.Vec.as_mut_slice list
              let s1 ← CoreModels.core.slice.Slice.swap s write read
              ok (back s1)
            else ok list) ⦃ list2 =>
            list2.val.length = n.val ∧
            (∀ j, j < write.val → list2.val[j]? = list.val[j]?) ∧
            list2.val[write.val]? = some vr ∧
            (∀ j, read.val + 1 ≤ j → j < n.val → list2.val[j]? = sorted[j]?) ⦄ := by
          by_cases hweq : write = read
          · subst hweq
            simp only [bne_self_eq_false, Bool.false_eq_true, ite_false]
            apply (spec_ok _).mpr
            refine ⟨hlen, fun _ _ => rfl, ?_, fun j hj1 hj2 => hsuf j (by omega) hj2⟩
            rw [List.getElem?_eq_getElem (by omega), ← hvr]
          · have hwbne : (write != read) = true := bne_iff_ne.mpr hweq
            simp only [hwbne, ite_true]
            apply spec_bind (vec_as_mut_slice_spec list)
            rintro ⟨s, back⟩ ⟨hs, hback⟩
            dsimp only at hs hback
            apply spec_bind (slice_swap_spec s write read (by rw [hs]; omega) (by rw [hs]; omega))
            intro s1 ⟨hs1len, _, hs1get⟩
            apply (spec_ok _).mpr
            have hwr_lt : write.val < read.val := by
              have : write.val ≠ read.val := fun heq => hweq (UScalar.eq_of_val_eq heq)
              omega
            refine ⟨by rw [hback, hs1len, hs, hlen], ?_, ?_, ?_⟩
            · intro j hj
              rw [hback, List.getElem?_eq_getElem (by rw [hs1len, hs]; omega),
                List.getElem?_eq_getElem (by omega), hs1get j (by rw [hs]; omega)]
              have h1' : j ≠ read.val := by omega
              have h2' : j ≠ write.val := by omega
              simp [h1', h2', hs]
            · rw [hback, List.getElem?_eq_getElem (by rw [hs1len, hs]; omega),
                hs1get write.val (by rw [hs]; omega)]
              have h1' : write.val ≠ read.val := by omega
              simp [h1', hs, hvr]
            · intro j hj1 hj2
              rw [hback, ← hsuf j (by omega) hj2,
                List.getElem?_eq_getElem (by rw [hs1len, hs]; omega),
                List.getElem?_eq_getElem (by omega), hs1get j (by rw [hs]; omega)]
              have h1' : j ≠ read.val := by omega
              have h2' : j ≠ write.val := by omega
              simp [h1', h2', hs]
        have hstep2 : (do
            let list2 ← if write != read then do
                let (s, back) ← CoreModels.alloc.vec.Vec.as_mut_slice list
                let s1 ← CoreModels.core.slice.Slice.swap s write read
                ok (back s1)
              else ok list
            let write2 ← write + 1#usize
            ok (list2, write2)) ⦃ p =>
              p.1.val.length = n.val ∧ p.2.val = write.val + 1 ∧
              (∀ j, j < write.val → p.1.val[j]? = list.val[j]?) ∧
              p.1.val[write.val]? = some vr ∧
              (∀ j, read.val + 1 ≤ j → j < n.val → p.1.val[j]? = sorted[j]?) ⦄ := by
          apply spec_bind hswap_step
          intro list2 ⟨hlen2, hpre2, hput2, hsuf2⟩
          step as ⟨write2, hwrite2⟩
          exact ⟨hlen2, by omega, hpre2, hput2, hsuf2⟩
        apply spec_bind hstep2
        rintro ⟨list2, write2⟩ ⟨hlen2, hwrite2, hpre2, hput2, hsuf2⟩
        dsimp only at hlen2 hwrite2 hpre2 hput2 hsuf2
        step as ⟨read1, hread1⟩
        refine ⟨list2, write2, read1, rfl, hlen2, by omega, by omega, by omega,
          fun j hj1 hj2 => hsuf2 j (by omega) hj2, ?_, ?_, ?_⟩
        · intro i j hij hj
          by_cases hjw : j < write.val
          · have hi2 : atU list2.val i = atU list.val i := by simp [atU, hpre2 i (by omega)]
            have hj2 : atU list2.val j = atU list.val j := by simp [atU, hpre2 j hjw]
            rw [hi2, hj2]; exact hstrict i j hij hjw
          · have hjeq : j = write.val := by omega
            subst hjeq
            have hj2 : atU list2.val write.val = vr.val := by simp [atU, hput2]
            have hi2 : atU list2.val i = atU list.val i := by simp [atU, hpre2 i (by omega)]
            rw [hi2, hj2]
            by_cases hiw : i = write.val - 1
            · rw [hiw, hlast, ← hvw_val]; exact hlt_sr
            · have h1' := hstrict i (write.val - 1) (by omega) (by omega)
              rw [hlast, ← hvw_val] at h1'; omega
        · rw [show write2.val - 1 = write.val by omega, show read1.val - 1 = read.val by omega]
          have hs_get : sorted[read.val]? = some (sorted[read.val]'(by omega)) :=
            List.getElem?_eq_getElem (by omega)
          simp [atU, hput2, hs_get, hvr_eq]
        · intro x
          constructor
          · rintro ⟨i, hi, hget⟩
            by_cases hiw : i < write.val
            · rw [hpre2 i hiw] at hget
              obtain ⟨j, hj, hjg⟩ := (hmem x).mp ⟨i, hiw, hget⟩
              exact ⟨j, by omega, hjg⟩
            · have hieq : i = write.val := by omega
              subst hieq
              rw [hput2] at hget
              cases Option.some.inj hget
              exact ⟨read.val, by omega, by rw [List.getElem?_eq_getElem (by omega), hvr_eq]⟩
          · rintro ⟨j, hj, hget⟩
            by_cases hjr : j < read.val
            · obtain ⟨i, hi, hig⟩ := (hmem x).mpr ⟨j, hjr, hget⟩
              exact ⟨i, by omega, by rw [hpre2 i hi]; exact hig⟩
            · have hjeq : j = read.val := by omega
              subst hjeq
              rw [List.getElem?_eq_getElem (by omega)] at hget
              have hx : x = vr := (Option.some.inj hget).symm.trans hvr_eq.symm
              exact ⟨write.val, by omega, by rw [hx]; exact hput2⟩
    apply spec_bind hbody
    rintro _ ⟨list1, write1, read1, rfl, hlen1, hw1, hwr1, hr1, hsuf1, hstr1, hlast1, hmem1⟩
    exact ih list1 write1 read1 hlen1 hw1 hwr1 (by omega) (by omega) hsuf1 hstr1 hlast1 hmem1

private theorem vec_pop_spec (v : CoreModels.alloc.vec.Vec Std.Usize) (hpos : 0 < v.val.length) :
    CoreModels.alloc.vec.Vec.pop v ⦃ res =>
      res.2.val.length = v.val.length - 1 ∧
      ∀ j, j < v.val.length - 1 → res.2.val[j]? = v.val[j]? ⦄ := by
  unfold CoreModels.alloc.vec.Vec.pop rust_primitives.sequence.seq_len
  have hvlen : (Slice.len v).val = v.val.length := by scalar_tac
  have hgt : Slice.len v > 0#usize := by scalar_tac
  simp only [bind_ok, hgt, ite_true]
  step as ⟨i, hi⟩
  unfold rust_primitives.sequence.seq_remove
  have hilt : i.val < v.val.length := by omega
  simp only [hilt, _root_.dite_true, bind_ok]
  apply (spec_ok _).mpr
  dsimp only
  have hdrop : v.val.drop (i.val + 1) = [] := List.drop_eq_nil_of_le (by omega)
  refine ⟨by simp only [Slice.from_val, hdrop, List.append_nil, List.length_take]; omega, fun j hj => ?_⟩
  simp only [Slice.from_val, hdrop, List.append_nil]
  exact List.getElem?_take_of_lt (by omega)

private theorem sort_dedup_usize_loop3_spec (write : Std.Usize) :
    ∀ k (list : CoreModels.alloc.vec.Vec Std.Usize),
      write.val ≤ list.val.length →
      list.val.length - write.val = k →
      ir_emit.sort_dedup_usize_loop3 list write ⦃ out =>
        out.val.length = write.val ∧
        ∀ j, j < write.val → out.val[j]? = list.val[j]? ⦄ := by
  intro k
  induction k with
  | zero =>
    intro list hle hk
    unfold ir_emit.sort_dedup_usize_loop3
    rw [loop.eq_def]
    have hng : ¬ (Slice.len list > write) := by scalar_tac
    simp only [ir_emit.sort_dedup_usize_loop3.body, CoreModels.alloc.vec.Vec.len,
      rust_primitives.sequence.seq_len, bind_ok, hng, ite_false]
    apply (spec_ok _).mpr
    exact ⟨by omega, fun _ _ => rfl⟩
  | succ k ih =>
    intro list hle hk
    unfold ir_emit.sort_dedup_usize_loop3
    rw [loop.eq_def]
    have hgt : Slice.len list > write := by scalar_tac
    have hbody : ir_emit.sort_dedup_usize_loop3.body write list ⦃ cf =>
        ∃ list1, cf = .cont list1 ∧
          list1.val.length = list.val.length - 1 ∧
          ∀ j, j < write.val → list1.val[j]? = list.val[j]? ⦄ := by
      unfold ir_emit.sort_dedup_usize_loop3.body
      simp only [CoreModels.alloc.vec.Vec.len, rust_primitives.sequence.seq_len, bind_ok, hgt, ite_true]
      apply spec_bind (vec_pop_spec list (by omega))
      rintro ⟨_, list1⟩ ⟨hlen1, hget1⟩
      apply (spec_ok _).mpr
      exact ⟨list1, rfl, hlen1, fun j hj => hget1 j (by omega)⟩
    apply spec_bind hbody
    rintro _ ⟨list1, rfl, hlen1, hget1⟩
    apply spec_mono (ih list1 (by omega) (by omega))
    intro out ⟨hlen2, hget2⟩
    exact ⟨hlen2, fun j hj => (hget2 j hj).trans (hget1 j hj)⟩

-- FULL arbitrary-length correctness & panic-freedom theorem for ir_emit.sort_dedup_usize:
-- For ANY Vec<usize> of ANY length, sort_dedup_usize terminates without panicking and produces
-- a strictly ascending (sorted, duplicate-free) Vec containing the exact same set of elements.
theorem sort_dedup_usize_correct (list : CoreModels.alloc.vec.Vec Std.Usize) :
    ir_emit.sort_dedup_usize list ⦃ out =>
      out.val.length ≤ list.val.length ∧
      (∀ i j (hi : i < j) (hj : j < out.val.length),
        (out.val[i]'(by omega)).val < (out.val[j]'hj).val) ∧
      (∀ x, x ∈ out.val ↔ x ∈ list.val) ⦄ := by
  unfold ir_emit.sort_dedup_usize
  simp only [CoreModels.alloc.vec.Vec.len, rust_primitives.sequence.seq_len, bind_ok]
  have hlen_eq : (Slice.len list).val = list.val.length := by scalar_tac
  have h1val : (1#usize).val = 1 := by decide
  by_cases hsmall : Slice.len list ≤ 1#usize
  · simp only [hsmall, ite_true]
    apply (spec_ok _).mpr
    have hle1 : list.val.length ≤ 1 := by scalar_tac
    exact ⟨Nat.le_refl _, fun i j hi hj => by omega, fun _ => Iff.rfl⟩
  · simp only [hsmall, ite_false]
    have hge2 : 2 ≤ list.val.length := by scalar_tac
    step as ⟨start, hstart⟩
    have hstart_val : start.val = list.val.length / 2 := by rw [hstart, hlen_eq]
    have hmh0 : MaxHeapRange list.val start.val (Slice.len list).val := by
      intro i hi
      have h21 : 2 * i + 1 ≥ (Slice.len list).val := by omega
      exact ⟨fun h1 => by omega, fun h2 => by omega⟩
    apply spec_bind (sort_dedup_usize_loop0_spec (Slice.len list) start.val list start hlen_eq.symm (by omega) rfl hmh0)
    intro list1 ⟨hlen1, hperm1, hmh1⟩
    have hsort1 : ∀ i j, (Slice.len list).val ≤ i → i ≤ j → j < (Slice.len list).val → atU list1.val i ≤ atU list1.val j :=
      fun _ _ h1 h2 h3 => by omega
    have hpart1 : ∀ i j, i < (Slice.len list).val → (Slice.len list).val ≤ j → j < (Slice.len list).val → atU list1.val i ≤ atU list1.val j :=
      fun _ _ _ h2 h3 => by omega
    apply spec_bind (sort_dedup_usize_loop1_spec (Slice.len list) ((Slice.len list).val - 1) list1 (Slice.len list) hlen1 (by omega) (Nat.le_refl _) rfl hmh1 hsort1 hpart1)
    intro list2 ⟨hlen2, hperm2, hsorted2⟩
    have hperm12 : List.Perm list2.val list.val := hperm2.trans hperm1
    have hmem_init : ∀ x, (∃ i < (1#usize).val, list2.val[i]? = some x) ↔ (∃ j < (1#usize).val, list2.val[j]? = some x) :=
      fun _ => Iff.rfl
    apply spec_bind (sort_dedup_usize_loop2_spec list2.val (Slice.len list) hlen2 hsorted2 ((Slice.len list).val - 1)
      list2 1#usize 1#usize hlen2 (by omega) (Nat.le_refl _) (by omega) (by omega)
      (fun _ _ _ => rfl) (fun _ _ hi hj => by omega) rfl hmem_init)
    rintro ⟨list3, write⟩ ⟨hlen3, hw1, hwn, hstrict3, hmem3⟩
    apply spec_mono (sort_dedup_usize_loop3_spec write (list3.val.length - write.val) list3 (by omega) rfl)
    intro out ⟨hout_len, hout_get⟩
    refine ⟨by omega, ?_, ?_⟩
    · intro i j hi hj
      have hi' : atU out.val i = atU list3.val i := by simp [atU, hout_get i (by omega)]
      have hj' : atU out.val j = atU list3.val j := by simp [atU, hout_get j (by omega)]
      have hst := hstrict3 i j hi (by omega)
      rw [← atU_of_lt (by omega), ← atU_of_lt hj, hi', hj']
      exact hst
    · intro x
      rw [← hperm12.mem_iff, ← hmem3 x]
      constructor
      · intro hx
        obtain ⟨i, hi, rfl⟩ := List.getElem_of_mem hx
        refine ⟨i, by omega, ?_⟩
        rw [← hout_get i (by omega), List.getElem?_eq_getElem hi]
      · rintro ⟨i, hi, hget⟩
        have hget' : out.val[i]? = some x := (hout_get i hi).trans hget
        have hi' : i < out.val.length := by omega
        rw [List.getElem?_eq_getElem hi'] at hget'
        cases Option.some.inj hget'
        exact List.getElem_mem _

end SortDedupUsize

end VerifiedBpf
