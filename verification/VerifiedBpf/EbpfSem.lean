import VerifiedBpf.CompilerProofs
open Aeneas Aeneas.Std llvmbpf_compiler llvmbpf_compiler.core
namespace VerifiedBpf

abbrev Word := BitVec 64
abbrev Memory := Word → BitVec 8
abbrev Reg := Nat

structure Frame where
  resume : Nat
  saved : Reg → Word

structure State where
  pc : Nat
  regs : Reg → Word
  mem : Memory
  frames : List Frame
  halted : Bool

structure Oracle where
  env : Bool
  helpers : Bool
  slots : Bool
  helperCount : Nat
  slotCount : Nat
  present : Nat → Bool
  helper : Nat → List Word → Memory → Word × Memory
  slot : Nat → Word
  access : State → Word → Nat → Bool → Bool
  frameTop : Nat → Word

def writeReg (s : State) (d : Reg) (v : Word) : State :=
  {s with regs := fun r => if r = d then v else s.regs r}

def advance (s : State) (k := 1) : State := {s with pc := s.pc+k}

def operand (s : State) : Arg → Word
  | .Reg r => s.regs r.val
  | .Imm i => i.bv.signExtend 64

def address (s : State) (r : Std.U8) (k : Std.I16) : Word :=
  s.regs r.val + k.bv.signExtend 64

def loadLE (m : Memory) (p : Word) : Nat → Word
  | 0 => 0
  | n+1 => loadLE m p n ||| ((m (p + BitVec.ofNat 64 n)).setWidth 64 <<< (8*n))

def storeLE (m : Memory) (p v : Word) (bytes : Nat) : Memory :=
  fun q => if (q-p).toNat < bytes then (v >>> (8*(q-p).toNat)).setWidth 8 else m q

def reverseBytes (x : Word) : Nat → Word
  | 0 => 0
  | n+1 => (reverseBytes x n <<< 8) ||| ((x >>> (8*n)) &&& 255)

def returnFrom (s : State) (v : Word) : State :=
  match s.frames with
  | [] => writeReg {s with halted := true} 0 v
  | f :: fs => writeReg {s with pc := f.resume, regs := f.saved, frames := fs} 0 v

def localCall (o : Oracle) (s : State) (target : Nat) (args : List Word) : State :=
  let top := o.frameTop (s.frames.length + 1)
  let f := Frame.mk (s.pc+1) s.regs
  let m := storeLE s.mem (top - 512) 0 512
  {s with pc := target, frames := f :: s.frames, mem := m, regs := fun r => if r = 10 then top else (0 :: args)[r]?.getD 0}

def minInt (n : Nat) : BitVec n := 1 <<< (n - 1)

def quotient {n} (signed rem : Bool) (x y : BitVec n) : BitVec n :=
  if signed then (if rem then x.srem y else x.sdiv y)
  else (if rem then x % y else x / y)

def ebpfDiv {n} (signed rem : Bool) (x y : BitVec n) : BitVec n :=
  if y = 0 then (if rem then x else 0)
  else if signed && x == minInt n && y == -1 then (if rem then 0 else x)
  else quotient signed rem x y

def alu {n} (op : Alu) (x y : BitVec n) : BitVec n :=
  let k := (y &&& BitVec.ofNat n (n-1)).toNat
  match op with
  | .Div s r => ebpfDiv s r x y
  | .Lsh => x <<< k
  | .Rsh => x >>> k
  | .Arsh => x.sshiftRight k
  | .Add => x + y
  | .Sub => x - y
  | .Mul => x * y
  | .Neg => -x
  | .And => x &&& y
  | .Or => x ||| y
  | .Xor => x ^^^ y
  | .Mov => y
  | .Sx w => (y.setWidth w.val).signExtend n

def compareWords {w} (op : Pred) (x y : BitVec w) : Bool :=
  match op with
  | .Eq => x == y
  | .Ne => x != y
  | .Set => (x &&& y) != 0
  | .Ugt => y.ult x
  | .Uge => y.ule x
  | .Ult => x.ult y
  | .Ule => x.ule y
  | .Sgt => y.slt x
  | .Sge => y.sle x
  | .Slt => x.slt y
  | .Sle => x.sle y

def rmwValue (op : Rmw) (old v expected : Word) : Word :=
  match op with
  | .Add => old + v
  | .Or => old ||| v
  | .And => old &&& v
  | .Xor => old ^^^ v
  | .Xchg => v
  | .Cmp => if old = expected then v else old

def low (w : Nat) (v : Word) : Word := (v.setWidth w).setWidth 64

def permitted (o : Oracle) (s : State) : Bpf → Prop
  | .Load _ r k w _ => o.access s (address s r k) (w.val/8) false
  | .Store r k w _ => o.access s (address s r k) (w.val/8) true
  | .Atomic r k wide _ _ _ =>
    let bytes := if wide then 8 else 4
    (address s r k &&& BitVec.ofNat 64 (bytes-1)) = 0 ∧ o.access s (address s r k) bytes true
  | _ => True

def EbpfSem.step (o : Oracle) (s : State) (i : Bpf) : State :=
  if s.halted then s else
  match i with
  | .Arithmetic wide op d src =>
    let x := s.regs d.val
    let y := operand s src
    writeReg (advance s) d.val (if wide then alu op x y
      else (alu op (x.setWidth 32) (y.setWidth 32)).setWidth 64)
  | .Endian d w swap =>
    let x := low w.val (s.regs d.val)
    writeReg (advance s) d.val (if swap then low w.val (reverseBytes x (w.val/8)) else x)
  | .Jump t => {s with pc := t.val}
  | .Branch wide p d src t =>
    let x := s.regs d.val
    let y := operand s src
    let take := if wide then compareWords p x y else compareWords p (x.setWidth 32) (y.setWidth 32)
    {s with pc := if take then t.val else s.pc+1}
  | .Load d r k w sign =>
    let x := (loadLE s.mem (address s r k) (w.val/8)).setWidth w.val
    writeReg (advance s) d.val (if sign then x.signExtend 64 else x.setWidth 64)
  | .Store r k w src =>
    advance {s with mem := storeLE s.mem (address s r k) (low w.val (operand s src)) (w.val/8)}
  | .Atomic d k wide r op fetch =>
    let n := if wide then 64 else 32
    let p := address s d k
    let old := low n (loadLE s.mem p (n/8))
    let v := rmwValue op old (low n (s.regs r.val)) (low n (s.regs 0))
    let t := advance {s with mem := storeLE s.mem p v (n/8)}
    if fetch then writeReg t (match op with | .Cmp => 0 | _ => r.val) old else t
  | .Immediate d x => writeReg (advance s 2) d.val x.bv
  | .Slot d k =>
    if o.env && o.slots && decide (k.val < o.slotCount)
    then writeReg (advance s 2) d.val (o.slot k.val) else returnFrom s 0
  | .Helper k =>
    if o.env && o.helpers && decide (k.val < o.helperCount) && o.present k.val then
      let (v,m) := o.helper k.val ([1,2,3,4,5].map s.regs) s.mem
      writeReg (advance {s with mem := m}) 0 v
    else returnFrom s 0
  | .Local t => localCall o s t.val ([1,2,3,4,5,6,7,8,9].map s.regs)
  | .Exit => returnFrom s (s.regs 0)

end VerifiedBpf
