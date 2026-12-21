import VerifiedBpf.RuntimeProofs
namespace VerifiedBpf

inductive Arch where
  | tso | arm

-- Event identifiers are arbitrary. An execution can contain infinitely
-- many events, processors and readers. Each location has its own coherence
-- order. A location represents one byte or a page permission descriptor.
structure History where
  hb : Nat → Nat → Prop
  trans : ∀ {a b c}, hb a b → hb b c → hb a c
  po : Nat → Nat → Prop
  ordered : ∀ {a b}, po a b → hb a b
  sw : Nat → Nat → Prop
  handoff : ∀ {a b}, sw a b → hb a b
  writes : Nat → Nat → Prop
  co : Nat → Nat → Nat → Prop
  total : ∀ {l a b}, writes l a → writes l b → a = b ∨ co l a b ∨ co l b a
  source : Nat → Nat → Nat
  value : Nat → Nat → Nat
  cpu : Nat → Nat
  fetch : Nat → Nat → Prop
  visible : Nat → Nat → Prop
  -- Coherence forbids reading before a visible write in modification order.
  reads : ∀ {l f}, fetch l f → writes l (source l f)
  coherent : ∀ {l f w}, fetch l f → visible w f → ¬ co l (source l f) w
  noFuture : ∀ {l f}, fetch l f → ¬ hb f (source l f)

inductive Maintenance where
  | dc | dsb | ic | isb

structure Publication (g : History) (a : Arch) (size : Nat) where
  map : Nat
  copy : Fin size → Nat
  protect : Nat
  sync : Nat
  release : Nat
  bytes : Fin size → BitVec 8
  mapped : ∀ i, g.po map (copy i)
  copied : ∀ i, g.writes i.val (copy i) ∧ g.value i.val (copy i) = (bytes i).toNat
  toRX : ∀ i, g.po (copy i) protect
  rx : g.writes size protect ∧ g.value size protect = 5
  synced : g.po protect sync
  published : g.po sync release

structure Reader (g : History) {a size} (p : Publication g a size) where
  acquire : Nat
  first : Nat
  run : Nat
  handed : g.sw p.release acquire
  entry : g.po acquire first
  executes : g.po first run
  sameCore : g.cpu first = g.cpu run
  code : ∀ i : Fin size, g.fetch i.val run
  page : g.fetch size run
  -- Exclusive mapping until quiescence, including the absence of aliases.
  live : ∀ l w, g.writes l w → (∀ i : Fin size, l = i.val → g.co l (p.copy i) w) →
    (l = size → g.co l p.protect w) → l ≤ size → g.hb run w

structure Cache (g : History) where
  event : Maintenance → Nat → Prop
  covers : Nat → Nat → Prop
  clean : Nat → Nat → Prop
  invalidate : Nat → Nat → Prop
  dcRule : ∀ {w d b l}, g.hb w d → event .dc d → covers d l → g.hb d b →
    event .dsb b → g.writes l w → clean w b
  icRule : ∀ {w b i d l}, clean w b → g.hb b i → event .ic i → covers i l →
    g.hb i d → event .dsb d → g.writes l w → invalidate w d
  contextRule : ∀ {w d s f}, invalidate w d → g.hb d s → event .isb s →
    g.cpu s = g.cpu f → g.hb s f → g.visible w f

def Protocol {g : History} {a size} (p : Publication g a size) (r : Reader g p) : Prop :=
  (∀ w f, g.writes size w → g.hb w f → g.visible w f) ∧ match a with
  | .tso => ∀ w f, g.hb w f → g.visible w f
  | .arm => ∃ cache : Cache g, cache.event .isb p.sync ∧ cache.event .isb r.first ∧
    ∀ i : Fin size, ∃ dc b ic d, cache.event .dc dc ∧ cache.covers dc i.val ∧
      cache.event .dsb b ∧ cache.event .ic ic ∧ cache.covers ic i.val ∧ cache.event .dsb d ∧
      g.po p.protect dc ∧ g.po dc b ∧ g.po b ic ∧ g.po ic d ∧ g.po d p.sync

theorem coherent_read (g : History) (l w f : Nat) (wr : g.writes l w) (rd : g.fetch l f)
    (vis : g.visible w f) (later : ∀ v, g.writes l v → g.co l w v → g.hb f v) :
    g.source l f = w := by
  rcases g.total (g.reads rd) wr with eq | stale | future
  · exact eq
  · exact False.elim (g.coherent rd vis stale)
  · exact False.elim (g.noFuture rd (later _ (g.reads rd) future))

theorem publication_safe {g : History} {a size} (p : Publication g a size) (r : Reader g p)
    (h : Protocol p r) :
    g.value size (g.source size r.run) = 5 ∧
    ∀ i : Fin size, g.value i.val (g.source i.val r.run) = (p.bytes i).toNat := by
  have start := g.trans (g.ordered p.published) (g.trans (g.handoff r.handed) (g.ordered r.entry))
  constructor
  · rw [coherent_read g _ _ _ p.rx.1 r.page (h.1 _ _ p.rx.1 (g.trans (g.ordered p.synced) (g.trans start (g.ordered r.executes))))]
    · exact p.rx.2
    · intro v hv co
      exact r.live _ v hv (fun i e => False.elim (i.isLt.ne e.symm)) (fun _ => co) le_rfl
  intro i
  have vis : g.visible (p.copy i) r.run := by
    have w := g.ordered (p.toRX i)
    cases a with
    | tso => exact h.2 _ _ (g.trans w (g.trans (g.ordered p.synced) (g.trans start (g.ordered r.executes))))
    | arm =>
      obtain ⟨c, _, isb, events⟩ := h.2
      obtain ⟨dc,b,ic,d,hdc,cd,hb,hic,ci,hd,t,u,v,z,e⟩ := events i
      have clean := c.dcRule (g.trans w (g.ordered t)) hdc cd (g.ordered u) hb (p.copied i).1
      have inv := c.icRule clean (g.ordered v) hic ci (g.ordered z) hd (p.copied i).1
      exact c.contextRule inv (g.trans (g.ordered e) start) isb r.sameCore (g.ordered r.executes)
  rw [coherent_read g _ _ _ (p.copied i).1 (r.code i) vis]
  · exact (p.copied i).2
  · intro v hv co
    refine r.live _ v hv ?_ (fun e => False.elim (i.isLt.ne e)) i.isLt.le
    intro j e
    rw [← Fin.ext e]
    exact co

end VerifiedBpf
