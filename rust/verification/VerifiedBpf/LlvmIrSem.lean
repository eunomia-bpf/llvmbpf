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


def permitted (o : Oracle) (s : State) : Instruction → Bool
  | .load addr _ w _ => o.access s (addr s) w.bytes false
  | .store addr _ w => o.access s (addr s) w.bytes true
  | .atomic addr _ w _ _ =>
    (addr s).toNat % w.bytes == 0 && o.access s (addr s) w.bytes true
  | _ => true

def compareBranch (cond : Bool) (s : State) (target : Nat) : PoisonOr State :=
  match llvmBranch (value (if cond then 1 else 0)) target (s.pc+1) with
  | value t => value {s with pc := t}
  | _ => ub

-- Register-level specification of basic blocks. Memory operations require a
-- live range from the embedding application, including active stack frames.
def blockStep (o : Oracle) (s : State) (i : Instruction) : PoisonOr State :=
  if s.halted then value s else
  if !permitted o s i then ub else
  match i with
  | .arithmetic a => llvmAluStep s a
  | .movsx d x w wide =>
    let v := ((x s).setWidth (8*w.bytes)).signExtend 64
    value (writeReg (advance s) d (if wide then v else (v.setWidth 32).setWidth 64))
  | .endian d w swap =>
    let v := s.regs d
    value (writeReg (advance s) d (if swap then reverseBytes v w.bytes
      else (v.setWidth (8*w.bytes)).setWidth 64))
  | .jump target => value {s with pc := target}
  | .branch op wide x y target =>
    compareBranch (if wide then compareWords op (x s) (y s)
      else compareWords op ((x s).setWidth 32) ((y s).setWidth 32)) s target
  | .load addr d w sign =>
    let raw := (loadLE s.mem (addr s) w.bytes).setWidth (8*w.bytes)
    value (writeReg (advance s) d (if sign then raw.signExtend 64 else raw.setWidth 64))
  | .store addr v w => value {s with pc := s.pc+1, mem := storeLE s.mem (addr s) (v s) w.bytes}
  | .atomic addr r w op fetch =>
    let old := loadLE s.mem (addr s) w.bytes
    let expected := ((s.regs 0).setWidth (8*w.bytes)).setWidth 64
    let v := rmwValue op old (s.regs r) expected
    let t := {s with pc := s.pc+1, mem := storeLE s.mem (addr s) v w.bytes}
    value (match op with
      | .compareExchange => writeReg t 0 old
      | .exchange => writeReg t r old
      | _ => if fetch then writeReg t r old else t)
  | .immediate d x => value (writeReg {s with pc := s.pc+2} d x)
  | .slot d k => match o.slot k with
    | some x => value (writeReg {s with pc := s.pc+2} d x)
    | none => value (returnFrom s 0)
  | .helper k => match o.helper k s.regs s.mem with
    | some (x,m) => value (writeReg {s with pc := s.pc+1, mem := m} 0 x)
    | none => value (returnFrom s 0)
  | .call t => value (localCall o s t)
  | .exit => value (returnFrom s (s.regs 0))

def blockSteps (o : Oracle) (p : Nat → Instruction) (s : State) : Nat → PoisonOr State
  | 0 => value s
  | n+1 => match blockStep o s (p s.pc) with
    | value t => blockSteps o p t n
    | _ => ub

end VerifiedBpf
