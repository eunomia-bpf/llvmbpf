import VerifiedBpf.Refinement
open Aeneas Aeneas.Std RustM llvmbpf_compiler llvmbpf_compiler.core
namespace VerifiedBpf

inductive Temp where
  | reg (v : V)
  | address | pointer | pair | slot
  | arg (n : Std.U8)
  deriving DecidableEq

open Temp

def widths : IrOp → List Std.U8
  | .Binary _ _ w .. | .Compare _ _ w .. | .Select _ w .. | .Swap w _
  | .LoadMem w | .StoreMem w _ | .AlignedMask w | .AtomicRmw _ w _
  | .CmpXchg w .. | .Extract w => [w]
  | .Extend _ _ w _ n | .Trunc _ w _ n => [w,n]
  | _ => []

def inputsOf : IrOp → List Temp
  | .Write _ a | .Trunc _ _ a _ | .Extend _ _ _ a _ | .Swap _ a
  | .Guard a _ | .Present _ a | .Return a | .BranchIf a _ => [reg a]
  | .Binary _ _ _ a b | .Compare _ _ _ a b => [reg a, reg b]
  | .Select _ _ c a b => [reg c, reg a, reg b]
  | .Offset _ => [reg .X]
  | .Pointer | .AlignedMask _ => [.address]
  | .LoadMem _ => [.pointer]
  | .StoreMem _ a | .AtomicRmw _ _ a => [.pointer, reg a]
  | .CmpXchg _ a c => [.pointer, reg a, reg c]
  | .Extract _ => [.pair]
  | .Count => [reg .B]
  | .Table => [reg .D]
  | .Bound _ => [reg .C]
  | .Element _ => [reg .E]
  | .Lookup _ => [.slot]
  | .Invoke => [reg .X, arg 1#u8, arg 2#u8, arg 3#u8, arg 4#u8, arg 5#u8]
  | .Call _ => [arg 1#u8, arg 2#u8, arg 3#u8, arg 4#u8, arg 5#u8,
      arg 6#u8, arg 7#u8, arg 8#u8, arg 9#u8]
  | _ => []

def outputOf : IrOp → Option Temp
  | .Read t _ | .Binary t .. | .Compare t .. | .Select t .. | .Trunc t ..
  | .Extend t .. | .Field t _ | .Present t _ => some (reg t)
  | .Constant _ | .EnvPresent => some (reg .A)
  | .Swap .. | .LoadMem _ | .AtomicRmw .. | .Extract _ | .Lookup false
  | .Invoke | .Call _ => some (reg .Q)
  | .Offset _ => some .address
  | .Pointer => some .pointer
  | .AlignedMask _ | .Table => some (reg .E)
  | .CmpXchg .. => some .pair
  | .Count => some (reg .C)
  | .Bound _ => some (reg .F)
  | .Element _ => some .slot
  | .Lookup true => some (reg .X)
  | .Argument r => some (arg r)
  | _ => none

def terminated : List IrOp → Bool
  | [] => false
  | .Label _ :: _ => false
  | .Guard _ a :: .Label b :: tail => decide (a = b) && terminated tail
  | .Guard .. :: _ => false
  | .Call _ :: .Write d .Q :: .Next n :: [] => decide (d = 0#u8 ∧ n = 1#u8)
  | .Call _ :: _ => false
  | .Next _ :: rest | .JumpTo _ :: rest | .BranchIf .. :: rest | .Return _ :: rest =>
    rest.all fun op => match op with | .Skip => true | _ => false
  | _ :: rest => terminated rest

def defined : List Temp → List IrOp → Bool
  | _, [] => true
  | seen, op :: rest =>
    (inputsOf op).all (fun x => decide (x ∈ seen)) &&
    (widths op).all (fun w => decide (w ∈ [1#u8,8#u8,16#u8,32#u8,64#u8])) &&
    match outputOf op with
    | none => defined seen rest
    | some t => decide (t ∉ seen) && defined (t :: seen) rest

def ssaWf (p : IrPlan) : Bool :=
  terminated (flatten p) && defined ([V.Zero,.One,.Minus,.Min32,.Min64,.Mask32,.Mask64].map reg) (flatten p)

def WidthOK : Bpf → Prop
  | .Arithmetic _ (.Sx w) .. | .Endian _ w _ | .Load _ _ _ w _ | .Store _ _ w _ =>
    w = 8#u8 ∨ w = 16#u8 ∨ w = 32#u8 ∨ w = 64#u8
  | _ => True

set_option maxRecDepth 8192
set_option maxHeartbeats 8000000
set_option linter.unusedSimpArgs false

theorem lower_ssa (i : Bpf) (h : WidthOK i) (p : IrPlan) (hp : lower_insn i = ok p) :
    ssaWf p = true := by
  cases i
  case' Arithmetic wide op d x =>
    cases op
    case' Div a b => cases a <;> cases b <;> cases wide
    case' Sx w => rcases h with rfl|rfl|rfl|rfl <;> cases wide
    all_goals try cases wide
  case' Atomic _ _ wide _ op f => cases wide <;> cases op <;> cases f
  case' Branch wide pred _ _ _ => cases wide <;> cases pred
  case' Endian d w swap => cases swap <;> rcases h with rfl|rfl|rfl|rfl
  case' Load d r k w sign => rcases h with rfl|rfl|rfl|rfl
  case' Store d k w v => rcases h with rfl|rfl|rfl|rfl

  all_goals
    simp (config := {decide := true}) only [lower_insn, inputs, calculation, result, table,
      bind_ok, Bool.false_eq_true, ite_true, ite_false] at hp
    rw [← ok_injective hp]
    rfl
end VerifiedBpf
