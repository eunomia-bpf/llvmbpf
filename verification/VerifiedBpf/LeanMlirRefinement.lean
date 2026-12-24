import VerifiedBpf.LlvmIrSem

namespace Upstream
/-
Released under Apache 2.0 license as described in the file LICENSE.
-/

structure PoisonOr (α : Type) where
  ofOption :: toOption : Option α
  deriving DecidableEq

namespace PoisonOr

/-! ### Constructors-/
@[match_pattern] def poison : PoisonOr α := ⟨none⟩
@[match_pattern] def value : α → PoisonOr α := (⟨some ·⟩)

instance : Monad PoisonOr where
  pure := value
  bind := fun a f => match a with
    | poison  => poison
    | value a => f a

end PoisonOr

notation:50 x " ≥ᵤ " y => BitVec.ule y x
notation:50 x " >ᵤ " y => BitVec.ult y x
notation:50 x " ≤ᵤ " y => BitVec.ule x y
notation:50 x " <ᵤ " y => BitVec.ult x y

notation:50 x " ≥ₛ " y => BitVec.sle y x
notation:50 x " >ₛ " y => BitVec.slt y x
notation:50 x " ≤ₛ " y => BitVec.sle x y
notation:50 x " <ₛ " y => BitVec.slt x y

instance {n} : ShiftLeft (BitVec n) := ⟨fun x y => x <<< y.toNat⟩

instance {n} : ShiftRight (BitVec n) := ⟨fun x y => x >>> y.toNat⟩

instance : Coe Bool (BitVec 1) := ⟨BitVec.ofBool⟩

namespace LLVM
open PoisonOr (value poison)

def IntW w := PoisonOr <| BitVec w

def and? {w : Nat} (x y : BitVec w) : IntW w :=
  .value <| x &&& y

def and {w : Nat} (x y : IntW w) : IntW w := do
  let x' ← x
  let y' ← y
  and? x' y'

def or? {w : Nat} (x y : BitVec w) : IntW w :=
  .value <| x ||| y

structure DisjointFlag where
  disjoint : Bool := false
  deriving Repr, DecidableEq, Lean.ToExpr

def or {w : Nat} (x y : IntW w)  (flag : DisjointFlag := {disjoint := false}) : IntW w := do
  let x' ← x
  let y' ← y
  if flag.disjoint ∧ x' &&& y' != 0 then
    .poison
  else
    or? x' y'

def xor? {w : Nat} (x y : BitVec w) : IntW w :=
  .value <| x ^^^ y

def xor {w : Nat} (x y : IntW w) : IntW w := do
  let x' ← x
  let y' ← y
  xor? x' y'

def add? {w : Nat} (x y : BitVec w) : IntW w :=
  .value <| x + y

structure NoWrapFlags where
  nsw : Bool := false
  nuw : Bool := false
  deriving Repr, DecidableEq, Lean.ToExpr

def add {w : Nat} (x y : IntW w) (flags : NoWrapFlags := {nsw := false , nuw := false}) : IntW w := do
  let x' ← x
  let y' ← y
  if flags.nsw ∧ BitVec.saddOverflow x' y' then
    .poison
  else if flags.nuw ∧ BitVec.uaddOverflow x' y' then
    .poison
  else
    add? x' y'

def sub? {w : Nat} (x y : BitVec w) : IntW w :=
  .value <| x - y

def sub {w : Nat} (x y : IntW w) (flags : NoWrapFlags := {nsw := false , nuw := false}) : IntW w := do
  let x' ← x
  let y' ← y
  if flags.nsw ∧ BitVec.ssubOverflow x' y' then
    .poison
  else if flags.nuw ∧ BitVec.usubOverflow x' y' then
    .poison
  else
    sub? x' y'

def mul? {w : Nat} (x y : BitVec w) : IntW w :=
  .value <| x * y

def mul {w : Nat} (x y : IntW w) (flags : NoWrapFlags := {nsw := false , nuw := false}) : IntW w := do
  let x' ← x
  let y' ← y

  if flags.nsw ∧ BitVec.smulOverflow x' y' then
    .poison
  else if flags.nuw ∧ BitVec.umulOverflow x' y' then
    .poison
  else
    mul? x' y'

def udiv? {w : Nat} (x y : BitVec w) : IntW w :=
  if y = 0 then
    .poison
  else
    .value <| x / y

structure ExactFlag where
  exact : Bool := false
  deriving Repr, DecidableEq, Lean.ToExpr

def sdiv? {w : Nat} (x y : BitVec w) : IntW w :=
  if y == 0 || (w != 1 && x == (BitVec.intMin w) && y == -1) then
    .poison
  else
    .value (x.sdiv y)

def urem? {w : Nat} (x y : BitVec w) : IntW w :=
  if y = 0 then
    .poison
  else
    .value <| x % y

def srem? {w : Nat} (x y : BitVec w) : IntW w :=
  if y == 0 || (w != 1 && x == (BitVec.intMin w) && y == -1) then
    .poison
  else
    .value <| BitVec.srem x y

def shl? {n} (op1 : BitVec n) (op2 : BitVec n) : IntW n :=
  if op2 >= n
  then .poison
  else .value (op1 <<< op2)

def shl {w : Nat} (x y : IntW w) (flags : NoWrapFlags := {nsw := false , nuw := false}) : IntW w := do
  let x' ← x
  let y' ← y
    -- "If the nsw keyword is present, then the shift produces a poison value if it shifts out any bits that disagree with the resultant sign bit."
  if flags.nsw ∧ ((x' <<< y').sshiftRight'  y' ≠ x') then
    .poison
  else if flags.nuw ∧ ((x' <<< y') >>> y' ≠ x') then
    .poison
  else
    shl? x' y'

def lshr? {n} (op1 : BitVec n) (op2 : BitVec n) : IntW n :=
  if op2 >= n
  then .poison
  else .value (op1 >>> op2)

def lshr {w : Nat} (x y : IntW w) (flag : ExactFlag := {exact := false}) : IntW w := do
  let x' ← x
  let y' ← y
  if flag.exact ∧(x' >>> y') <<< y' ≠ x' then
    .poison
  else
    lshr? x' y'

def ashr? {n} (op1 : BitVec n) (op2 : BitVec n) : IntW n :=
  if op2 >= n
  then .poison
  else .value (op1.sshiftRight' op2)

def ashr {w : Nat} (x y : IntW w) (flag : ExactFlag := {exact := false}) : IntW w := do
  let x' ← x
  let y' ← y
  if flag.exact ∧ (x' >>> y') <<< y' ≠ x' then
    .poison
  else
    ashr? x' y'

inductive IntPred where
  | eq
  | ne
  | ugt
  | uge
  | ult
  | ule
  | sgt
  | sge
  | slt
  | sle
deriving Inhabited, DecidableEq, Repr, Lean.ToExpr

def icmp' {w : Nat} (c : IntPred) (x y : BitVec w) : Bool :=
  match c with
    | .eq => (x == y)
    | .ne => (x != y)
    | .sgt => (x >ₛ y)
    | .sge => (x ≥ₛ y)
    | .slt => (x <ₛ y)
    | .sle => (x ≤ₛ y)
    | .ugt => (x >ᵤ y)
    | .uge => (x ≥ᵤ y)
    | .ult => (x <ᵤ y)
    | .ule => (x ≤ᵤ y)

def icmp? {w : Nat} (c : IntPred) (x y : BitVec w) : IntW 1 :=
  .value ↑(icmp' c x y)

def icmp {w : Nat} (c : IntPred) (x y : IntW w) : IntW 1 := do
  let x' ← x
  let y' ← y
  icmp? c x' y'

end LLVM
end Upstream

open llvmbpf_compiler llvmbpf_compiler.core Upstream.LLVM
namespace VerifiedBpf

def upstreamBinary {w} (op : Bin) (x y : BitVec w) : IntW w :=
  let a : IntW w := .value x
  let b : IntW w := .value y
  match op with
  | .Add => add a b
  | .Sub => sub a b
  | .Mul => mul a b
  | .And => and a b
  | .Or => or a b
  | .Xor => xor a b
  | .Shl => shl a b
  | .Lshr => lshr a b
  | .Ashr => ashr a b
  | .Udiv => udiv? x y
  | .Urem => urem? x y
  | .Sdiv => sdiv? x y
  | .Srem => srem? x y

def strengthen {w} (op : Bin) (v : IntW w) : PoisonOr (BitVec w) :=
  match v.toOption with
  | some x => .value x
  | none => match op with
    | .Udiv | .Urem | .Sdiv | .Srem => .ub
    | _ => .poison

theorem binary_refines {w} (hw : w = 32 ∨ w = 64) (op : Bin) (x y : BitVec w) :
    llvmBinary op x y = strengthen op (upstreamBinary op x y) := by
  cases op <;> try rfl
  all_goals
    simp only [upstreamBinary, llvmBinary, llvmShift, llvmDiv, quotient, udiv?, urem?,
      sdiv?, srem?, Bool.or_eq_true, Bool.and_eq_true, beq_iff_eq,
      show (w != 1) = true by rcases hw with rfl | rfl <;> decide,
      show BitVec.intMin w = minInt w by rcases hw with rfl | rfl <;> decide,
      Bool.false_eq_true, false_and, true_and, or_false, ite_false, ite_true]
  all_goals
    first
    | change (if y.toNat ≥ w then _ else _) = strengthen _ (shl? x y)
    | change (if y.toNat ≥ w then _ else _) = strengthen _ (lshr? x y)
    | change (if y.toNat ≥ w then _ else _) = strengthen _ (ashr? x y)
    | split <;> rename_i h <;> first | erw [ite_eq_left h]; rfl | erw [ite_eq_right h]; rfl
  all_goals
    have hg : y ≥ (↑w : BitVec w) ↔ y.toNat ≥ w := by rcases hw with rfl | rfl <;> rfl
    simp only [shl?, lshr?, ashr?, hg]
    split <;> rename_i h <;> first | erw [ite_eq_left h]; rfl | erw [ite_eq_right h]; rfl

def upstreamPred : Pred → IntPred
  | .Eq => .eq
  | .Ne | .Set => .ne
  | .Ugt => .ugt
  | .Uge => .uge
  | .Ult => .ult
  | .Ule => .ule
  | .Sgt => .sgt
  | .Sge => .sge
  | .Slt => .slt
  | .Sle => .sle

def upstreamCompare {w} (p : Pred) (x y : BitVec w) : IntW 1 :=
    (match p with
     | .Set => icmp .ne (Upstream.PoisonOr.value (x &&& y)) (.value 0)
     | _ => icmp (upstreamPred p) (.value x) (.value y))

theorem compare_refines {w} (p : Pred) (x y : BitVec w) :
    upstreamCompare p x y = Upstream.PoisonOr.value (BitVec.ofBool (compareWords p x y)) := by
  cases p <;> rfl

end VerifiedBpf
