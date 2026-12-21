import Std
namespace VerifiedBpf
abbrev Word := BitVec 64
abbrev Reg := Fin 11

inductive Shift where
  | left | right | arith

def shift {n} (op : Shift) (x : BitVec n) (k : Nat) : BitVec n :=
  match op with
  | .left => x <<< k
  | .right => x >>> k
  | .arith => x.sshiftRight k

def quotient {n} (signed rem : Bool) (x y : BitVec n) : BitVec n :=
  if signed then (if rem then x.srem y else x.sdiv y)
  else (if rem then x % y else x / y)

def minInt (n : Nat) : BitVec n := 1 <<< (n - 1)

def ebpfDiv {n} (signed rem : Bool) (x y : BitVec n) : BitVec n :=
  if y = 0 then (if rem then x else 0)
  else if signed && x == minInt n && y == -1 then (if rem then 0 else x)
  else quotient signed rem x y

inductive Arithmetic where
  | div (signed rem : Bool)
  | bitShift (op : Shift)
  | add | sub | mul | neg | band | bor | xor | mov

def alu {n} (op : Arithmetic) (x y : BitVec n) : BitVec n :=
  match op with
  | .div s r => ebpfDiv s r x y
  | .bitShift k => shift k x (y &&& BitVec.ofNat n (n-1)).toNat
  | .add => x + y
  | .sub => x - y
  | .mul => x * y
  | .neg => -x
  | .band => x &&& y
  | .bor => x ||| y
  | .xor => x ^^^ y
  | .mov => y

structure Frame where
  resume : Nat
  saved : Reg → Word

structure State where
  pc : Nat
  regs : Reg → Word
  mem : Word → BitVec 8
  frames : List Frame
  halted : Bool

def writeReg (s : State) (d : Reg) (v : Word) : State :=
  {s with regs := fun r => if r = d then v else s.regs r}

structure AluInsn where
  op : Arithmetic
  wide : Bool
  dst : Reg
  src : State → Word

def aluStep (s : State) (i : AluInsn) : State :=
  let x := s.regs i.dst
  let y := i.src s
  writeReg {s with pc := s.pc+1} i.dst (if i.wide then alu i.op x y
    else (alu i.op (x.setWidth 32) (y.setWidth 32)).setWidth 64)


abbrev Memory := Word → BitVec 8
structure Oracle where
  helper : Nat → (Reg → Word) → Memory → Option (Word × Memory)
  slot : Nat → Option Word
  access : State → Word → Nat → Bool → Bool
  frameTop : Nat → Word

inductive Width where
  | byte | half | word | double

def Width.bytes : Width → Nat
  | .byte => 1
  | .half => 2
  | .word => 4
  | .double => 8

def extendWord (w : Width) (signed : Bool) (v : Word) : Word :=
  let low := v.setWidth (8 * w.bytes)
  if signed then low.signExtend 64 else low.setWidth 64

def loadLE (m : Memory) (p : Word) : Nat → Word
  | 0 => 0
  | n+1 => loadLE m p n ||| ((m (p + BitVec.ofNat 64 n)).setWidth 64 <<< (8*n))

def storeLE (m : Memory) (p v : Word) (bytes : Nat) : Memory :=
  fun q => if (q-p).toNat < bytes then (v >>> (8*(q-p).toNat)).setWidth 8 else m q

def reverseBytes (x : Word) : Nat → Word
  | 0 => 0
  | n+1 => (reverseBytes x n <<< 8) ||| ((x >>> (8*n)) &&& 255)

inductive Comparison where
  | eq | ne | set | gt | ge | lt | le | sgt | sge | slt | sle

def compareWords {w} (op : Comparison) (x y : BitVec w) : Bool :=
  match op with
  | .eq => x == y
  | .ne => x != y
  | .set => (x &&& y) != 0
  | .gt => y.ult x
  | .ge => y.ule x
  | .lt => x.ult y
  | .le => x.ule y
  | .sgt => y.slt x
  | .sge => y.sle x
  | .slt => x.slt y
  | .sle => x.sle y

inductive Rmw where
  | add | bor | band | xor | exchange | compareExchange

def rmwValue (op : Rmw) (old v expected : Word) : Word :=
  match op with
  | .add => old + v
  | .bor => old ||| v
  | .band => old &&& v
  | .xor => old ^^^ v
  | .exchange => v
  | .compareExchange => if old = expected then v else old

abbrev Operand := State → Word

inductive Instruction where
  | arithmetic (i : AluInsn)
  | movsx (d : Reg) (x : Operand) (w : Width) (wide : Bool)
  | endian (d : Reg) (w : Width) (swap : Bool)
  | jump (target : Nat)
  | branch (op : Comparison) (wide : Bool) (x y : Operand) (target : Nat)
  | load (addr : Operand) (d : Reg) (w : Width) (signed : Bool)
  | store (addr v : Operand) (w : Width)
  | atomic (addr : Operand) (r : Reg) (w : Width) (op : Rmw) (fetch : Bool)
  | immediate (d : Reg) (x : Word)
  | slot (d : Reg) (k : Nat)
  | helper (id : Nat)
  | call (target : Nat)
  | exit

def advance (s : State) (k := 1) : State := {s with pc := s.pc+k}

def returnFrom (s : State) (v : Word) : State :=
  match s.frames with
  | [] => writeReg {s with halted := true} 0 v
  | f :: fs => writeReg {s with pc := f.resume, regs := f.saved, frames := fs} 0 v

def localCall (o : Oracle) (s : State) (target : Nat) : State :=
  let top := o.frameTop (s.frames.length + 1)
  let f := Frame.mk (s.pc+1) s.regs
  let m := storeLE s.mem (top - 512) 0 512
  writeReg (writeReg {s with pc := target, frames := f :: s.frames, mem := m} 10 top) 0 0

def atomicStep (s : State) (p : Word) (r : Reg) (w : Width) (op : Rmw) (fetch : Bool) : State :=
  let old := loadLE s.mem p w.bytes
  let v := rmwValue op old (s.regs r) (extendWord w false (s.regs 0))
  let t := advance {s with mem := storeLE s.mem p v w.bytes}
  match op with
  | .compareExchange => writeReg t 0 old
  | .exchange => writeReg t r old
  | _ => if fetch then writeReg t r old else t

def smallStep (o : Oracle) (s : State) (i : Instruction) : State :=
  if s.halted then s else
  match i with
  | .arithmetic a => aluStep s a
  | .movsx d x w wide =>
    let v := extendWord w true (x s)
    writeReg (advance s) d (if wide then v else extendWord .word false v)
  | .endian d w swap => writeReg (advance s) d (if swap then reverseBytes (s.regs d) w.bytes
    else extendWord w false (s.regs d))
  | .jump target => {s with pc := target}
  | .branch op wide x y target =>
    let take := if wide then compareWords op (x s) (y s)
      else compareWords op ((x s).setWidth 32) ((y s).setWidth 32)
    if take then {s with pc := target} else advance s
  | .load addr d w sign =>
    writeReg (advance s) d (extendWord w sign (loadLE s.mem (addr s) w.bytes))
  | .store addr v w => advance {s with mem := storeLE s.mem (addr s) (v s) w.bytes}
  | .atomic addr r w op fetch => atomicStep s (addr s) r w op fetch
  | .immediate d x => writeReg (advance s 2) d x
  | .slot d k =>
    match o.slot k with
    | some x => writeReg (advance s 2) d x
    | none => returnFrom s 0
  | .helper k =>
    match o.helper k s.regs s.mem with
    | some (x,m) => writeReg (advance {s with mem := m}) 0 x
    | none => returnFrom s 0
  | .call t => localCall o s t
  | .exit => returnFrom s (s.regs 0)

def ebpf_steps (o : Oracle) (p : Nat → Instruction) (s : State) : Nat → State
  | 0 => s
  | n+1 => ebpf_steps o p (smallStep o s (p s.pc)) n

end VerifiedBpf
