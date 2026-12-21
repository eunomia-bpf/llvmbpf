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

end VerifiedBpf
