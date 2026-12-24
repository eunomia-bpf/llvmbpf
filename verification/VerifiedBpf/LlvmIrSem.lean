import VerifiedBpf.EbpfSem
open Aeneas Aeneas.Std llvmbpf_compiler llvmbpf_compiler.core
namespace VerifiedBpf

inductive PoisonOr (α : Type) where
  | value (x : α)
  | poison
  | ub

open PoisonOr

def llvmDiv {n} (signed rem : Bool) (x y : BitVec n) : PoisonOr (BitVec n) :=
  if y = 0 ∨ (signed ∧ x = minInt n ∧ y = -1) then ub
  else value (quotient signed rem x y)

def llvmShift {n} (f : Nat → BitVec n) (amount : BitVec n) : PoisonOr (BitVec n) :=
  if amount.toNat ≥ n then poison else value (f amount.toNat)

def llvmBinary {n} (op : Bin) (x y : BitVec n) : PoisonOr (BitVec n) :=
  match op with
  | .Add => value (x+y)
  | .Sub => value (x-y)
  | .Mul => value (x*y)
  | .And => value (x &&& y)
  | .Or => value (x ||| y)
  | .Xor => value (x ^^^ y)
  | .Shl => llvmShift (fun a => x <<< a) y
  | .Lshr => llvmShift (fun a => x >>> a) y
  | .Ashr => llvmShift x.sshiftRight y
  | .Udiv => llvmDiv false false x y
  | .Urem => llvmDiv false true x y
  | .Sdiv => llvmDiv true false x y
  | .Srem => llvmDiv true true x y

def llvmBranch (c : PoisonOr Bool) (yes no : PoisonOr State) : PoisonOr State :=
  match c with
  | value b => if b then yes else no
  | _ => ub

deriving instance DecidableEq for V

-- Integer temporaries are zero-padded. Keep i1 values as booleans.
structure Machine where
  s : State
  word : V → Word := fun _ => 0
  flag : V → Bool := fun _ => false
  addr : Word := 0
  ptr : Word := 0
  pair : Word := 0
  args : List Word := []
  index : Nat := 0
  count : Nat := 0

def Machine.get (m : Machine) : V → Word
  | .Zero => 0
  | .One => 1
  | .Minus => -1
  | .Min32 => 2147483648
  | .Min64 => 9223372036854775808
  | .Mask32 => 31
  | .Mask64 => 63
  | v => m.word v

def Machine.put (m : Machine) (t : V) (x : Word) : Machine :=
  {m with word := fun v => if v = t then x else m.word v}

def Machine.test (m : Machine) (t : V) (b : Bool) : Machine :=
  {m with flag := fun v => if v = t then b else m.flag v}

abbrev Cont := Machine → PoisonOr State

def bindInt {n} (v : PoisonOr (BitVec n)) (k : Word → PoisonOr State) : PoisonOr State :=
  match v with
  | value x => k (x.setWidth 64)
  | poison => poison
  | ub => ub

def atomicIR (o : Oracle) (m : Machine) (w : Nat) (op : Rmw) (x cmp : Word)
    (pair : Bool) (next : Cont) : PoisonOr State :=
  if o.access m.s m.ptr (w/8) true then
    let old := low w (loadLE m.s.mem m.ptr (w/8))
    let v := rmwValue op old x cmp
    let t := {m with s := {m.s with mem := storeLE m.s.mem m.ptr v (w/8)}}
    next (if pair then {t with pair := old} else t.put .Q old)
  else ub

-- Each operation receives the remainder of the block as a continuation.
-- A failed guard returns from the current function without executing the tail.
def runOp (o : Oracle) (i : IrOp) (next : Cont) (m : Machine) : PoisonOr State :=
  match i with
  | .Skip | .Label _ => next m
  | .Read t x => next (m.put t (operand m.s x))
  | .Constant x => next (m.put .A x.bv)
  | .Write d a => next {m with s := writeReg m.s d.val (m.get a)}
  | .Binary t op w a b =>
    if w = 1#u8 then
      match op with
      | .And => next (m.test t (m.flag a && m.flag b))
      | .Or => next (m.test t (m.flag a || m.flag b))
      | _ => ub
    else
      bindInt (llvmBinary op ((m.get a).setWidth w.val) ((m.get b).setWidth w.val))
        (fun v => next (m.put t v))
  | .Compare t p w a b =>
    next (m.test t (compareWords p ((m.get a).setWidth w.val) ((m.get b).setWidth w.val)))
  | .Select t _ c a b => next (m.put t (if m.flag c then m.get a else m.get b))
  | .Trunc t w a n => next (m.put t (((m.get a).setWidth w.val).setWidth n.val |>.setWidth 64))
  | .Extend t sign w a n =>
    let x := (m.get a).setWidth w.val
    next (m.put t ((if sign then x.signExtend n.val else x.setWidth n.val).setWidth 64))
  | .Swap w a => next (m.put .Q (reverseBytes (m.get a) (w.val/8)))
  | .Offset k => next {m with addr := m.get .X + k.bv.signExtend 64}
  | .Pointer => next {m with ptr := m.addr}
  | .LoadMem w =>
    if o.access m.s m.ptr (w.val/8) false then
      next (m.put .Q (loadLE m.s.mem m.ptr (w.val/8)))
    else ub
  | .StoreMem w a =>
    if o.access m.s m.ptr (w.val/8) true then
      next {m with s := {m.s with mem := storeLE m.s.mem m.ptr (m.get a) (w.val/8)}}
    else ub
  | .AlignedMask w => next (m.put .E (m.addr &&& BitVec.ofNat 64 (w.val/8-1)))
  | .Guard a _ => llvmBranch (value (m.flag a)) (next m) (value (returnFrom m.s 0))
  | .AtomicRmw op w a => atomicIR o m w.val op (m.get a) 0 false next
  | .CmpXchg w a c => atomicIR o m w.val .Cmp (m.get a) (m.get c) true next
  | .Extract _ => next (m.put .Q m.pair)
  | .EnvPresent => next (m.test .A o.env)
  | .Field t i => next (m.put t (BitVec.ofNat 64 i.val))
  | .Count => next {m with count := if m.get .B = 1 then o.helperCount else o.slotCount}
  | .Table => next (m.test .E (if m.get .D = 0 then o.helpers else o.slots))
  | .Bound k => next (m.test .F (decide (k.val < m.count)))
  | .Present t a => next (m.test t (m.flag a))
  | .Element k => next {m with index := k.val}
  | .Lookup true => next (m.test .X (o.present m.index))
  | .Lookup false => next (m.put .Q (o.slot m.index))
  | .Argument r => next {m with args := m.args ++ [m.s.regs r.val]}
  | .Invoke =>
    let (v,mem) := o.helper m.index m.args m.s.mem
    next ({m with s := {m.s with mem := mem}}.put .Q v)
  | .Call t => value (localCall o m.s t.val m.args)
  | .Return a => value (returnFrom m.s (m.get a))
  | .JumpTo t => value {m.s with pc := t.val}
  | .Next k => value (advance m.s k.val)
  | .BranchIf c t =>
    llvmBranch (value (m.flag c)) (value {m.s with pc := t.val}) (value (advance m.s))

def flatten : IrPlan → List IrOp
  | .Short a => a.val
  | .Calc a b c => a.val ++ b.val ++ c.val
  | .Block a => a.val
  | .Lookup a b => a.val ++ b.val

def evalPlan (o : Oracle) (s : State) (p : IrPlan) : PoisonOr State :=
  if s.halted then value s else
  (flatten p).foldr (runOp o) (fun _ => ub) {s}

def evalLower (o : Oracle) (s : State) (i : Bpf) : RustM (PoisonOr State) := do
  let p ← lower_insn i
  RustM.ok (evalPlan o s p)

end VerifiedBpf
