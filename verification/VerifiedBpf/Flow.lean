-- A conservative intraprocedural semantics for Charon's unstructured MIR.
-- Every branch and unwind edge is possible in `Walk`. `GuardedWalk` refines `Walk`
-- for a single guard call outcome `(guardEvent, outcome)` by following only the
-- matching `Switch` arm when the guard's destination local (or its discriminant)
-- has not been overwritten or mutably borrowed.
namespace Flow

inductive GuardTerm where
  | other : GuardTerm
  | call (dest : Nat) (normal : Nat) : GuardTerm
  | switchBool (var : Nat) (onTrue onFalse : Nat) : GuardTerm
  | switchDiscr (var : Nat) (arms : List (Nat × Nat)) (fallback : Nat) : GuardTerm
  deriving DecidableEq

structure Block where
  event : String
  next : List Nat
  operations : String
  writes : List Nat := []
  term : GuardTerm := .other

def termValid (b : Block) : Bool :=
  match b.term with
  | .other => true
  | .call _ normal => b.next.contains normal
  | .switchBool _ onTrue onFalse => b.next.contains onTrue && b.next.contains onFalse
  | .switchDiscr _ arms fallback =>
      arms.all (fun p => b.next.contains p.2) && b.next.contains fallback

def closed (code : List Block) : Bool :=
  !code.isEmpty && code.all fun b => b.next.all (· < code.length) && termValid b

structure Body where
  code : List Block
  valid : closed code = true

inductive Walk (f : Body) : Nat → List Block → Nat → Prop where
  | nil (i) : Walk f i [] i
  | step {i j k b trace} : f.code[i]? = some b → j ∈ b.next →
      Walk f j trace k → Walk f i (b :: trace) k

protected theorem in_bounds (f : Body) {i trace k} (path : Walk f i trace k)
    (start : i < f.code.length) : k < f.code.length := by
  induction path with
  | nil => exact start
  | step atBlock edge _ ih =>
    have valid := f.valid
    simp only [closed, Bool.and_eq_true, List.all_eq_true, decide_eq_true_eq] at valid
    exact ih ((valid.2 _ (List.mem_of_getElem? atBlock)).1 _ edge)

-- A cut is closed under every successor up to the first required event.
def cut (f : Body) (required : String) (forbidden : Nat) (region : List Nat) : Bool :=
  region.contains 0 && region.all fun i =>
    match f.code[i]? with
    | none => false
    | some b => i != forbidden &&
        (b.event == required || b.next.all region.contains)

protected theorem precedes (f : Body) (required : String) (forbidden : Nat) (region : List Nat)
    (certificate : cut f required forbidden region = true)
    {trace} (path : Walk f 0 trace forbidden) : ∃ a ∈ trace, a.event = required := by
  simp only [cut, Bool.and_eq_true, List.all_eq_true, List.contains_iff_mem] at certificate
  suffices ∀ i, Walk f i trace forbidden → i ∈ region → ∃ a ∈ trace, a.event = required from
    this 0 path certificate.1
  clear path
  intro i walk
  generalize eq : forbidden = k at walk
  induction walk with
  | nil i =>
    intro mem
    have h := certificate.2 i mem
    subst i
    cases hx : f.code[forbidden]? <;> simp [hx] at h
  | @step i j k a t block edge _ ih =>
    intro mem
    by_cases found : a.event = required
    · exact ⟨a, by simp, found⟩
    have h := certificate.2 i mem
    simp [block, found] at h
    obtain ⟨x, hx, eq⟩ := ih eq (h.2 _ edge)
    exact ⟨x, List.mem_cons_of_mem _ hx, eq⟩

def Requires (f : Body) (pc : Nat) (event prerequisite : String) : Prop :=
  (f.code[pc]?).map Block.event = some event ∧
  ∀ trace, Walk f 0 trace pc → ∃ a ∈ trace, a.event = prerequisite

-- Guard-outcome-refined transitions: tracks whether a local currently holds the
-- return value of `guardEvent` (assumed equal to `outcome`), clearing tracking on
-- any statement write/mutable borrow or subsequent call overwriting that local.
def guardSuccs (guardEvent : String) (outcome : Nat) (b : Block)
    (known : Option Nat) : List (Nat × Option Nat) :=
  let kAfterStmts := match known with
    | some v => if b.writes.contains v then none else some v
    | none => none
  if b.event == guardEvent then
    match b.term with
    | .call d normal =>
        b.next.map fun j => (j, if j == normal then some d else none)
    | _ =>
        b.next.map fun j => (j, none)
  else
    match b.term, kAfterStmts with
    | .switchBool v onTrue onFalse, some kv =>
        if v == kv then
          if outcome == 1 then [(onTrue, some kv)]
          else if outcome == 0 then [(onFalse, some kv)]
          else b.next.map fun j => (j, some kv)
        else
          b.next.map fun j => (j, some kv)
    | .switchDiscr v arms fallback, some kv =>
        if v == kv then
          match arms.find? (fun p => p.1 == outcome) with
          | some (_, tgt) => [(tgt, some kv)]
          | none => [(fallback, some kv)]
        else
          b.next.map fun j => (j, some kv)
    | .call d _, some kv =>
        let k' := if d == kv then none else some kv
        b.next.map fun j => (j, k')
    | _, k =>
        b.next.map fun j => (j, k)

inductive GuardedWalk (f : Body) (guardEvent : String) (outcome : Nat) :
    (Nat × Option Nat) → List Block → (Nat × Option Nat) → Prop where
  | nil (s) : GuardedWalk f guardEvent outcome s [] s
  | step {i k j k' endState b trace} :
      f.code[i]? = some b →
      (j, k') ∈ guardSuccs guardEvent outcome b k →
      GuardedWalk f guardEvent outcome (j, k') trace endState →
      GuardedWalk f guardEvent outcome (i, k) (b :: trace) endState

private theorem guardSuccs_mem_next {guardEvent : String} {outcome : Nat} {b : Block}
    {k k' : Option Nat} {j : Nat}
    (hv : termValid b = true) (hmem : (j, k') ∈ guardSuccs guardEvent outcome b k) :
    j ∈ b.next := by
  unfold guardSuccs at hmem
  dsimp only at hmem
  split at hmem
  · cases ht : b.term with
    | call d normal =>
      simp only [ht, List.mem_map] at hmem
      obtain ⟨x, hx, heq⟩ := hmem
      cases heq; exact hx
    | other | switchBool _ _ _ | switchDiscr _ _ _ =>
      simp only [ht, List.mem_map] at hmem
      obtain ⟨x, hx, heq⟩ := hmem
      cases heq; exact hx
  · cases ht : b.term with
    | other =>
      simp only [ht, List.mem_map] at hmem
      obtain ⟨x, hx, heq⟩ := hmem
      cases heq; exact hx
    | call d normal =>
      cases hks : (match k with | some v => if b.writes.contains v then none else some v | none => none) with
      | none =>
        simp only [ht, hks, List.mem_map] at hmem
        obtain ⟨x, hx, heq⟩ := hmem
        cases heq; exact hx
      | some kv =>
        simp only [ht, hks, List.mem_map] at hmem
        obtain ⟨x, hx, heq⟩ := hmem
        cases heq; exact hx
    | switchBool v onTrue onFalse =>
      simp only [termValid, ht, Bool.and_eq_true, List.contains_iff_mem] at hv
      cases hks : (match k with | some w => if b.writes.contains w then none else some w | none => none) with
      | none =>
        simp only [ht, hks, List.mem_map] at hmem
        obtain ⟨x, hx, heq⟩ := hmem
        cases heq; exact hx
      | some kv =>
        simp only [ht, hks] at hmem
        split at hmem
        · split at hmem
          · simp only [List.mem_singleton, Prod.mk.injEq] at hmem
            rcases hmem with ⟨rfl, _⟩; exact hv.1
          · split at hmem
            · simp only [List.mem_singleton, Prod.mk.injEq] at hmem
              rcases hmem with ⟨rfl, _⟩; exact hv.2
            · simp only [List.mem_map] at hmem
              obtain ⟨x, hx, heq⟩ := hmem
              cases heq; exact hx
        · simp only [List.mem_map] at hmem
          obtain ⟨x, hx, heq⟩ := hmem
          cases heq; exact hx
    | switchDiscr v arms fallback =>
      simp only [termValid, ht, Bool.and_eq_true, List.all_eq_true, List.contains_iff_mem] at hv
      cases hks : (match k with | some w => if b.writes.contains w then none else some w | none => none) with
      | none =>
        simp only [ht, hks, List.mem_map] at hmem
        obtain ⟨x, hx, heq⟩ := hmem
        cases heq; exact hx
      | some kv =>
        simp only [ht, hks] at hmem
        split at hmem
        · cases hfind : arms.find? (fun p => p.1 == outcome) with
          | none =>
            simp only [hfind, List.mem_singleton, Prod.mk.injEq] at hmem
            rcases hmem with ⟨rfl, _⟩; exact hv.2
          | some p =>
            simp only [hfind, List.mem_singleton, Prod.mk.injEq] at hmem
            rcases hmem with ⟨rfl, _⟩
            exact hv.1 p (List.mem_of_find?_eq_some hfind)
        · simp only [List.mem_map] at hmem
          obtain ⟨x, hx, heq⟩ := hmem
          cases heq; exact hx

-- Every GuardedWalk is a valid Walk (strict refinement of the over-approximated CFG).
protected theorem guarded_walk_to_walk (f : Body) (guardEvent : String) (outcome : Nat)
    {s e trace} (p : GuardedWalk f guardEvent outcome s trace e) :
    Walk f s.1 trace e.1 := by
  induction p with
  | nil s => exact Walk.nil s.1
  | step atBlock hmem _ ih =>
    have valid := f.valid
    simp only [closed, Bool.and_eq_true, List.all_eq_true] at valid
    have htv := (valid.2 _ (List.mem_of_getElem? atBlock)).2
    exact Walk.step atBlock (guardSuccs_mem_next htv hmem) ih

def guardUnreachable (f : Body) (guardEvent : String) (outcome : Nat)
    (forbidden : Nat) (region : List (Nat × Option Nat)) : Bool :=
  region.contains (0, none) && region.all fun st =>
    match f.code[st.1]? with
    | none => false
    | some b => st.1 != forbidden &&
        (guardSuccs guardEvent outcome b st.2).all region.contains

protected theorem guard_blocks_forbidden (f : Body) (guardEvent : String) (outcome : Nat)
    (forbidden : Nat) (region : List (Nat × Option Nat))
    (cert : guardUnreachable f guardEvent outcome forbidden region = true)
    {trace k'} (path : GuardedWalk f guardEvent outcome (0, none) trace (forbidden, k')) :
    False := by
  simp only [guardUnreachable, Bool.and_eq_true, List.all_eq_true, List.contains_iff_mem] at cert
  suffices ∀ s, GuardedWalk f guardEvent outcome s trace (forbidden, k') → s ∈ region → False from
    this (0, none) path cert.1
  clear path
  intro s walk
  generalize heq : (forbidden, k') = e at walk
  induction walk with
  | nil s =>
    intro hmem
    have h := cert.2 s hmem
    subst heq
    cases hx : f.code[forbidden]? <;> simp [hx] at h
  | @step i k j k1 e b t atBlock hedge _ ih =>
    intro hmem
    have h := cert.2 (i, k) hmem
    simp [atBlock] at h
    exact ih heq (h.2 _ _ hedge)

-- Stronger than `Requires`: proves BOTH that `guardEvent` executes on every path to `pc`
-- AND that if `guardEvent` returns `badOutcome`, `pc` is unreachable along every path.
def GuardedBy (f : Body) (pc : Nat) (event guardEvent : String) (badOutcome : Nat) : Prop :=
  Requires f pc event guardEvent ∧
  ∀ trace k', GuardedWalk f guardEvent badOutcome (0, none) trace (pc, k') → False

end Flow
