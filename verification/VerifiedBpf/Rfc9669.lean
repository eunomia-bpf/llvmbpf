import VerifiedBpf.Refinement
import VerifiedBpf.LeanMlirRefinement
open CoreModels Aeneas Aeneas.Std RustM llvmbpf_compiler llvmbpf_compiler.core
open Aeneas.Std hiding namespace core alloc
namespace VerifiedBpf
set_option maxRecDepth 4096
set_option maxHeartbeats 4000000

namespace Rfc9669

-- Little-endian wire format, with checked slice indexing and PC arithmetic.
def fields (b : Slice Std.U8) (pc : Std.Usize) : RustM Insn := do
  let p ← pc * 8#usize
  let op ← Slice.index_usize b p
  let q ← p + 1#usize
  let ds ← Slice.index_usize b q
  let srcByte ← Slice.index_usize b q
  let src ← srcByte >>> 4#i32
  let idx2 ← p + 2#usize
  let a ← Slice.index_usize b idx2
  let idx3 ← p + 3#usize
  let z ← Slice.index_usize b idx3
  let off : Std.I16 := ⟨BitVec.fromLEBytes [a.bv, z.bv]⟩
  let idx4 ← p + 4#usize
  let u ← Slice.index_usize b idx4
  let idx5 ← p + 5#usize
  let v ← Slice.index_usize b idx5
  let idx6 ← p + 6#usize
  let w ← Slice.index_usize b idx6
  let idx7 ← p + 7#usize
  let x ← Slice.index_usize b idx7
  let imm : Std.I32 := ⟨BitVec.fromLEBytes [u.bv, v.bv, w.bv, x.bv]⟩
  ok ⟨op, ds &&& 15#u8, src, off, imm⟩

def destination (i : Insn) (pc : Std.Usize) : RustM Std.I64 := do
  let delta ← if i.op = 6#u8 then ok (IScalar.cast .I64 i.imm)
    else if i.op = 133#u8 then ok (IScalar.cast .I64 i.imm)
    else ok (IScalar.cast .I64 i.off)
  let next ← UScalar.hcast .I64 pc + 1#i64
  next + delta

def arithmetic (k : Std.U8) (off : Std.I16) : RustM Alu :=
  match k with
  | 0#uscalar => ok .Add
  | 1#uscalar => ok .Sub
  | 2#uscalar => ok .Mul
  | 3#uscalar | 9#uscalar => ok (.Div (decide (off = 1#i16)) (decide (k = 9#u8)))
  | 4#uscalar => ok .Or
  | 5#uscalar => ok .And
  | 6#uscalar => ok .Lsh
  | 7#uscalar => ok .Rsh
  | 8#uscalar => ok .Neg
  | 10#uscalar => ok .Xor
  | 11#uscalar => if off = 0#i16 then ok .Mov else ok (.Sx (IScalar.hcast .U8 off))
  | _ => ok .Arsh

def condition (k : Std.U8) : RustM Pred :=
  match k with
  | 1#uscalar => ok .Eq
  | 2#uscalar => ok .Ugt
  | 3#uscalar => ok .Uge
  | 4#uscalar => ok .Set
  | 5#uscalar => ok .Ne
  | 6#uscalar => ok .Sgt
  | 7#uscalar => ok .Sge
  | 10#uscalar => ok .Ult
  | 11#uscalar => ok .Ule
  | 12#uscalar => ok .Slt
  | _ => ok .Sle

def atomicOp (k : Std.I32) : RustM Rmw :=
  match k with
  | 0#iscalar => ok .Add
  | 4#iscalar => ok .Or
  | 5#iscalar => ok .And
  | 10#iscalar => ok .Xor
  | 14#iscalar => ok .Xchg
  | _ => ok .Cmp

def size (bits : Std.U8) : RustM Std.U8 :=
  match bits with
  | 0#uscalar => ok 32#u8
  | 8#uscalar => ok 16#u8
  | 16#uscalar => ok 8#u8
  | _ => ok 64#u8

def argument (i : Insn) (c : Std.U8) : RustM Arg :=
  if c = 1#u8 then ok (.Reg i.src)
  else if c = 3#u8 then ok (.Reg i.src)
  else if c != 2#u8 then
    if i.op &&& 8#u8 != 0#u8 then ok (.Reg i.src) else ok (.Imm i.imm)
  else ok (.Imm i.imm)

-- Cases are interpreted on validated encodings. Nonzero LDDW sources
-- use the ABI's dense relocation index supplied by the program traversal.
def opcode (b : Slice Std.U8) (pc : Std.Usize) (slot : Std.U32)
    (i : Insn) (c k w : Std.U8) (a : Arg) : RustM Bpf :=
  match i.op with
  | 24#uscalar =>
    if i.src = 0#u8 then do
      let next ← pc + 1#usize
      let hi ← fields b next
      let upper ← IScalar.cast .I64 hi.imm <<< 32#i32
      let lower := UScalar.hcast .I64 (IScalar.hcast .U32 i.imm)
      ok (.Immediate i.dst (upper ||| lower))
    else ok (.Slot i.dst slot)
  | 149#uscalar => ok .Exit
  | 5#uscalar | 6#uscalar => do
    let t ← destination i pc
    ok (.Jump (IScalar.hcast .Usize t))
  | 133#uscalar =>
    if i.src = 1#u8 then do
      let t ← destination i pc
      ok (.Local (IScalar.hcast .Usize t))
    else ok (.Helper (IScalar.hcast .U32 i.imm))
  | 212#uscalar | 220#uscalar | 215#uscalar =>
    ok (.Endian i.dst (IScalar.hcast .U8 i.imm) (i.op != 212#u8))
  | 195#uscalar | 219#uscalar => do
    let code ← i.imm >>> 4#i32
    let op ← atomicOp code
    ok (.Atomic i.dst i.off (decide (w = 64#u8)) i.src op (i.imm &&& 1#i32 != 0#i32))
  | _ => match c with
    | 1#uscalar => ok (.Load i.dst i.src i.off w (i.op &&& 128#u8 != 0#u8))
    | 2#uscalar | 3#uscalar => ok (.Store i.dst i.off w a)
    | 4#uscalar | 7#uscalar => do
      let op ← arithmetic k i.off
      ok (.Arithmetic (decide (c = 7#u8)) op i.dst a)
    | _ => do
      let p ← condition k
      let t ← destination i pc
      ok (.Branch (decide (c = 5#u8)) p i.dst a (IScalar.hcast .Usize t))

def specAt (b : Slice Std.U8) (pc : Std.Usize) (slot : Std.U32) : RustM Bpf := do
  let i ← fields b pc
  let c := i.op &&& 7#u8
  let k ← i.op >>> 4#i32
  let w ← size (i.op &&& 24#u8)
  let a ← argument i c
  opcode b pc slot i c k w a

end Rfc9669
open Rfc9669

theorem fields_exact (b : Slice Std.U8) (p : Std.Usize) : decode b p = fields b p := by
  simp only [decode, fields, lift, bind_ok, CoreModels.core.num.I16.from_le_bytes,
    CoreModels.core.num.I32.from_le_bytes, rust_primitives.arithmetic.from_le_bytes_i16,
    rust_primitives.arithmetic.from_le_bytes_i32]
  rfl

theorem instruction_exact (b : Slice Std.U8) (p : Std.Usize) (slot : Std.U32) :
    instruction b p slot = specAt b p slot := by
  simp only [instruction, specAt, opcode, fields_exact, llvmbpf_compiler.core.target, destination,
    argument, arithmetic, condition, atomicOp, size, lift, bind_ok]
  rfl

theorem push_value {α : Type} {v w : Slice α} {x : α}
    (h : CoreModels.alloc.vec.Vec.push v x = ok w) : w.val = v.val ++ [x] := by
  simp only [CoreModels.alloc.vec.Vec.push, rust_primitives.sequence.seq_push] at h
  split at h
  · erw [bind_ok] at h
    rw [← ok_injective h]
    simp
  · erw [bind_fail] at h
    exact False.elim (fail_not_ok h)

theorem add_value {x y z : Std.Usize} (h : (x + y : RustM _) = ok z) :
    z.val = x.val + y.val := by
  have eq := UScalar.tryMk_eq .Usize (x.val + y.val)
  change UScalar.tryMk .Usize (x.val + y.val) = ok z at h
  rw [h] at eq
  simp at eq
  exact eq.1

def span : Bpf → Std.Usize
  | .Immediate .. | .Slot .. => 2#usize
  | _ => 1#usize

theorem span_step (b : Slice Std.U8) (pc : Std.Usize) (slot : Std.U32) (i : Bpf)
    (h : instruction b pc slot = ok i) (q : Std.Usize)
    (step : (pc + span i : RustM _) = ok q) : nextPc b pc = ok q := by
  unfold instruction at h
  obtain ⟨j, hj, h⟩ := bind_success h
  unfold decode at hj
  obtain ⟨p, hp, hj⟩ := bind_success hj
  obtain ⟨op, ho, hj⟩ := bind_success hj
  have hop : j.op = op := by
    repeat' first | obtain ⟨_, _, hj⟩ := bind_success hj
    exact (congrArg Insn.op (ok_injective hj)).symm
  simp only [nextPc, hp, ho, bind_ok, ← hop]
  simp only [lift, bind_ok] at h
  obtain ⟨k, hk, h⟩ := bind_success h
  obtain ⟨w, hw, h⟩ := bind_success h
  obtain ⟨x, hx, h⟩ := bind_success h
  clear * - h step
  split at h
  all_goals try split at h
  all_goals
    repeat' first | obtain ⟨_, _, h⟩ := bind_success h
    rw [← ok_injective h] at step
    split <;> first
      | contradiction
      | erw [bind_ok]; exact step
      | rename_i he; exfalso; revert he; simp (config := {decide := true}) only [*]

def RawEntry (b : Slice Std.U8) (e : Std.Usize × Bpf) : Prop :=
  ∃ slot j, specAt b e.1 slot = ok e.2 ∧ fields b e.1 = ok j ∧ valid j = ok true

def slotUpdate (sites : List Std.Usize) (p : Std.Usize) : Bpf → List Std.Usize
  | .Slot .. => sites ++ [p]
  | _ => sites

-- Reconstruct the relocation table in wire order, independently of Vec.push.
inductive Listing (b : Slice Std.U8) : List (Std.Usize × Bpf) → List Std.Usize → Prop
  | empty : Listing b [] []
  | emit {ops sites p i} (l : Std.Usize) : Listing b ops sites → l.val = sites.length →
      specAt b p (UScalar.cast .U32 l) = ok i →
      Listing b (ops ++ [(p,i)]) (slotUpdate sites p i)

theorem traversal (b : Slice Std.U8) (len n : Std.Usize)
    (hl : CoreModels.core.slice.Slice.len b = ok len)
    (hn : (len / 8#usize : RustM _) = ok n)
    (validAt : ∀ p, Boundary b n p → p < n → valid_at b p n = ok true)
    (ops : Slice (Std.Usize × Bpf)) (slots : Slice Std.Usize) (helpers : Std.U32)
    (p : Std.Usize) (bd : Boundary b n p)
    (listing : Listing b ops.val slots.val) (inv : ∀ e ∈ ops.val, RawEntry b e)
    (out : Slice (Std.Usize × Bpf) × Slice Std.Usize × Std.U32)
    (run : decode_program_loop b ops slots helpers p = ok out) :
    Listing b out.1.val out.2.1.val ∧ ∀ e ∈ out.1.val, RawEntry b e := by
  unfold decode_program_loop at run
  rw [loop.eq_def] at run
  obtain ⟨r, body, rest⟩ := bind_success run
  simp only [decode_program_loop.body, hl, hn, bind_ok] at body
  split at body
  · rename_i lt
    obtain ⟨l, lengthEq, body⟩ := bind_success body
    simp only [lift, bind_ok] at body
    obtain ⟨i, hi, body⟩ := bind_success body
    obtain ⟨⟨ss,hs,step⟩, advanceInfo, body⟩ := bind_success body
    obtain ⟨os, push, body⟩ := bind_success body
    obtain ⟨q, add, body⟩ := bind_success body
    have hsiz : step = span i := by
      cases i <;> try exact (congrArg (fun x => x.2.2) (ok_injective advanceInfo)).symm
      all_goals
        obtain ⟨_, _, h⟩ := bind_success advanceInfo
        exact (congrArg (fun x => x.2.2) (ok_injective h)).symm
    rw [hsiz] at add
    apply ok_injective at body
    subst r
    change decode_program_loop b os ss hs q = ok out at rest
    have next := span_step b p _ i hi q add
    have updated : Listing b os.val ss.val := by
      have sites : ss.val = slotUpdate slots.val p i := by
        cases i
        case Slot =>
          obtain ⟨v, hv, eq⟩ := bind_success advanceInfo
          have e : v = ss := congrArg Prod.fst (ok_injective eq)
          rw [← e]
          exact push_value hv
        case Helper =>
          obtain ⟨_, _, eq⟩ := bind_success advanceInfo
          exact congrArg Slice.val (congrArg Prod.fst (ok_injective eq)).symm
        all_goals exact congrArg Slice.val (congrArg Prod.fst (ok_injective advanceInfo)).symm
      rw [push_value push, sites]
      refine Listing.emit l listing ?_ (by rw [← instruction_exact]; exact hi)
      change ok slots.len = ok l at lengthEq
      rw [← ok_injective lengthEq, Slice.len_val]
    have hinv : ∀ e ∈ os.val, RawEntry b e := by
      rw [push_value push]
      intro e he
      rcases List.mem_append.mp he with old | new
      · exact inv e old
      obtain rfl := List.mem_singleton.mp new
      obtain ⟨j, dec, validJ, _⟩ := valid_at_sound (validAt _ bd lt)
      rw [instruction_exact] at hi
      rw [fields_exact] at dec
      exact ⟨_, j, hi, dec, validJ⟩
    exact traversal b len n hl hn validAt os ss hs q (.next bd lt next) updated hinv out rest
  · apply ok_injective at body
    subst r
    change ok (ops, slots, helpers) = ok out at rest
    rw [← ok_injective rest]
    exact ⟨listing, inv⟩
termination_by n.val - p.val
decreasing_by
  have hq := add_value add
  have pos : (span i).val > 0 := by cases i <;> simp [span]
  have hp : p.val < n.val := by assumption
  change n.val - q.val < n.val - p.val
  rw [hq, hsiz]
  rw [← Nat.sub_sub]
  exact Nat.sub_lt (Nat.sub_pos_of_lt hp) pos

theorem raw_decode_sound (b : Slice Std.U8) (m : llvmbpf_compiler.core.Module)
    (hv : valid_prog b = ok true) (hd : decode_program b = ok (some m)) :
    Listing b m.ops.val m.slots.val ∧ ∀ e ∈ m.ops.val, RawEntry b e := by
  obtain ⟨len,n,hl,hn,_,_,_,vat⟩ := validator_sound b hv
  have empty (α : Type) : CoreModels.alloc.vec.Vec.new α = ok (Slice.new α) := by
    unfold CoreModels.alloc.vec.Vec.new rust_primitives.sequence.seq_empty
    erw [bind_ok]
    rfl
  simp only [decode_program, hv, bind_ok, ite_true, empty] at hd
  erw [bind_ok, bind_ok] at hd
  obtain ⟨⟨ops,slots,helpers⟩, run, eq⟩ := bind_success hd
  have hm := Option.some.inj (ok_injective eq)
  subst m
  exact traversal b len n hl hn vat _ _ _ _ .start .empty (by simp [Slice.new_val]) _ run


-- Execute the applicable integer fragment using the pinned semantics.
-- The plan machine supplies memory, control flow and i1 flag operations.
def pinnedOp (o : Oracle) (op : IrOp) (next : Cont) (m : Machine) : PoisonOr State :=
  match op with
  | .Binary t bin w a b =>
    if w.val = 32 ∨ w.val = 64 then
      bindInt (strengthen bin (upstreamBinary bin ((m.get a).setWidth w.val) ((m.get b).setWidth w.val)))
        (fun v => next (m.put t v))
    else runOp o op next m
  | .Compare t pred w a b =>
    let x := (m.get a).setWidth w.val
    let y := (m.get b).setWidth w.val
    let c := upstreamCompare pred x y
    match c.toOption with
    | some bit => next (m.test t (bit == 1))
    | none => .poison
  | _ => runOp o op next m

theorem pinned_op_eq (o : Oracle) : pinnedOp o = runOp o := by
  funext op next m
  cases op <;> try rfl
  case Binary t bin w a b =>
    simp only [pinnedOp]
    split
    · rename_i hw
      have ne : w ≠ 1#u8 := by
        intro eq
        rw [eq] at hw
        exact (by decide : ¬((1#u8 : Std.U8).val = 32 ∨ (1#u8 : Std.U8).val = 64)) hw
      rw [← binary_refines hw]
      simp only [runOp, ne, ite_false]
    · rfl
  case Compare t p w a b =>
    simp only [pinnedOp, runOp]
    erw [compare_refines p ((m.get a).setWidth w.val) ((m.get b).setWidth w.val)]
    cases compareWords p ((m.get a).setWidth w.val) ((m.get b).setWidth w.val) <;> rfl

def pinnedLower (o : Oracle) (s : State) (i : Bpf) : RustM (PoisonOr State) := do
  let plan ← lower_insn i
  ok (if s.halted then .value s else (flatten plan).foldr (pinnedOp o) (fun _ => .ub) {s})

-- The relocation environment supplies the dense index at pseudo-LDDW sites.
-- Each step must have a successful wire decode at the actual current PC.
inductive RawTrace (b : Slice Std.U8) (o : Oracle) : State → Nat → State → Prop
  | zero (s) : RawTrace b o s 0 s
  | halt (s n) : s.halted = true → RawTrace b o s (n+1) s
  | step {s t n i} (p : Std.Usize) (slot : Std.U32) :
      s.halted = false → p.val = s.pc → specAt b p slot = ok i → permitted o s i →
      RawTrace b o (EbpfSem.step o s i) n t → RawTrace b o s (n+1) t

theorem raw_bytes_end_to_end_refines (o : Oracle) (s : State) (b : Slice Std.U8)
    (m : llvmbpf_compiler.core.Module) (hd : decode_program b = ok (some m))
    (n : Nat) (safe : safeTrace o m s n) :
    valid_prog b = ok true ∧ RawTrace b o s n (ebpfSteps o m s n) ∧
    runProgram o b s n = ok (.value (ebpfSteps o m s n)) ∧
    (∀ s i, pinnedLower o s i = evalLower o s i) := by
  obtain ⟨hv,eq⟩ := extracted_lower_trace_refines o s b m hd n safe
  refine ⟨hv, ?_, eq, ?_⟩
  · clear eq
    induction n generalizing s with
    | zero => exact .zero s
    | succ n ih =>
      cases live : s.halted
      · obtain ⟨i,hi,hp,rest⟩ := safe live
        simp only [ebpfSteps, live, Bool.false_eq_true, ite_false, hi]
        unfold fetch at hi
        obtain ⟨⟨p,j⟩,found,hj⟩ := Option.map_eq_some_iff.mp hi
        change j = i at hj
        subst j
        obtain ⟨slot,_,spec,_,_⟩ := (raw_decode_sound b m hv hd).2 _ (List.mem_of_find?_eq_some found)
        have pc := List.find?_some found
        change (p.val == s.pc) = true at pc
        exact .step p slot live (beq_iff_eq.mp pc) spec hp (ih _ rest)
      · simp only [ebpfSteps, live, ite_true]
        exact .halt s n live
  · intro t i
    rw [pinnedLower, pinned_op_eq]
    rfl

end VerifiedBpf
