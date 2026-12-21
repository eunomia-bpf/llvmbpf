import VerifiedBpf.EbpfSem
namespace VerifiedBpf
inductive PoisonOr (α : Type) where
  | value (x : α)
  | poison
  | ub

open PoisonOr

def llvmDiv {n} (signed rem : Bool) (x y : BitVec n) : PoisonOr (BitVec n) :=
  if y = 0 ∨ (signed ∧ x = minInt n ∧ y = -1) then ub
  else value (quotient signed rem x y)

def guardedDiv {n} (signed rem : Bool) (x y : BitVec n) : PoisonOr (BitVec n) :=
  let d := if y = 0 ∨ (signed ∧ x = minInt n ∧ y = -1) then 1 else y
  match llvmDiv signed rem x d with
  | value z => value (if y = 0 then (if rem then x else 0) else z)
  | poison => poison
  | ub => ub

def llvmShift {n} (k : Shift) (x : BitVec n) (a : Nat) : PoisonOr (BitVec n) :=
  if a ≥ n then poison else value (shift k x a)

def llvmBranch (cond : PoisonOr (BitVec 1)) (yes no : Nat) : PoisonOr Nat :=
  match cond with
  | value x => value (if x = 0 then no else yes)
  | _ => ub

def stackRead (stack : Nat → BitVec 8) (addr bytes alignment : Nat) :
    PoisonOr (Nat → BitVec 8) :=
  if addr + bytes > 512 ∨ addr % alignment ≠ 0 then ub
  else value (fun i => if i < bytes then stack (addr + i) else 0)

def lowered {n} (op : Arithmetic) (x y : BitVec n) : PoisonOr (BitVec n) :=
  match op with
  | .div s r => guardedDiv s r x y
  | .bitShift k => llvmShift k x (y &&& BitVec.ofNat n (n-1)).toNat
  | .add => value (x + y)
  | .sub => value (x - y)
  | .mul => value (x * y)
  | .neg => value (-x)
  | .band => value (x &&& y)
  | .bor => value (x ||| y)
  | .xor => value (x ^^^ y)
  | .mov => value y

def finish {n} (s : State) (d : Reg) : PoisonOr (BitVec n) → PoisonOr State
  | value v => value (writeReg {s with pc := s.pc+1} d (v.setWidth 64))
  | _ => ub

def llvmAluStep (s : State) (i : AluInsn) : PoisonOr State :=
  let x := s.regs i.dst
  let y := i.src s
  if i.wide then finish s i.dst (lowered i.op x y)
  else finish s i.dst (lowered i.op (x.setWidth 32) (y.setWidth 32))

end VerifiedBpf
