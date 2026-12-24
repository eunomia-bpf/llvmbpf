import VerifiedBpf.Rfc9669
open VerifiedBpf Aeneas Aeneas.Std RustM llvmbpf_compiler llvmbpf_compiler.core

deriving instance DecidableEq for Arg, Pred, Rmw, Alu, Bpf

def hexBytes : List Char → Option (List Std.U8)
  | [] => some []
  | a :: b :: rest => do
    let digit := fun (c : Char) => "0123456789abcdef".toList.idxOf c.toLower
    let x := digit a
    let y := digit b
    guard (x < 16 && y < 16)
    let tail ← hexBytes rest
    return ⟨BitVec.ofNat 8 (16*x + y)⟩ :: tail
  | _ => none

def context : Oracle where
  env := true
  helpers := true
  slots := true
  helperCount := 2
  slotCount := 1
  present i := i == 1
  helper _ args m := (args.foldl (· + ·) 0, m)
  slot _ := 40
  access _ _ _ _ := true
  frameTop n := BitVec.ofNat 64 (0x100000 + 1024*n)

def checkProgram (b : Slice Std.U8) (s : State) (fuel : Nat) : Option Word := do
  let .ok (some m) := (decode_program b).match | none
  let mut slot := 0#u32
  for (p, i) in m.ops.val do
    let .ok j := (Rfc9669.specAt b p slot).match | none
    guard (i = j)
    if let .Slot .. := j then
      let .ok k := (slot + 1#u32 : RustM _).match | none
      slot := k
  let mut state := s
  for _ in [:fuel] do
    let some i := fetch m state.pc | none
    let .ok (.value t) := (evalLower context state i).match | none
    state := t
    if state.halted then return state.regs 0
  none

def evaluate (program data : String) (values : List String) : Option Nat := do
  let code ← hexBytes program.toList
  let bytes ← hexBytes data.toList
  let regs ← values.mapM String.toNat?
  let mem : Memory := fun p => if p.toNat < 4096 then 0 else ((bytes[p.toNat - 4096]?).map UScalar.bv).getD 0
  let get := fun r => BitVec.ofNat 64 (regs[r]?.getD 0)
  if h : code.length ≤ Usize.max then
    let result ← checkProgram (Slice.from code h) ⟨0, get, mem, [], false⟩ 100000
    return result.toNat
  else none

def main (args : List String) : IO Unit := do
  let program :: data :: regs := args | throw (IO.userError "expected code hex, memory hex and registers")
  let some result := evaluate program data regs | throw (IO.userError "invalid program, input or execution")
  IO.println result
