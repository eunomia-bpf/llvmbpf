import VerifiedBpf.NativeValidatorProofs

open CoreModels Aeneas Aeneas.Std RustM llvmbpf_compiler_core
namespace VerifiedBpf

set_option maxHeartbeats 4000000
set_option maxRecDepth 4096

-- Integer result rules from jyh/x86lean, Apache-2.0.
namespace NativeX86
inductive Size where
  | b | w | d | q

abbrev Val := BitVec 64

namespace Size

/-- The all-ones mask of this width, as a 64-bit value. -/
def mask : Size → Val
  | .b => 0xFF
  | .w => 0xFFFF
  | .d => 0xFFFFFFFF
  | .q => 0xFFFFFFFFFFFFFFFF

end Size

namespace Value
def trunc (sz : Size) (v : Val) : Val := v &&& sz.mask
end Value

def addResult (sz : Size) (a b : Val) : Val := Value.trunc sz (a + b)
def subResult (sz : Size) (a b : Val) : Val := Value.trunc sz (a - b)

end NativeX86

theorem x86_emit_passes_native_validator (source image : Slice Std.U8)
    (h : native.compile_native_x86_64 source = ok (some image)) :
    ∃ code, Payload image code ∧ llvmbpf_runtime_core.validator.verify_native
      1#u32 code 0#usize = ok true :=
  (compiled_checked source 1#u32 image h).2

theorem x86_add_encoding (buf out : Slice Std.U8)
    (run : x86_64.arithmetic buf true .Add = ok out) :
    out.val = buf.val ++ [72#u8, 1#u8, 200#u8] := by
  simp only [x86_64.arithmetic, x86_64.width, ite_true] at run
  obtain ⟨more, push, run⟩ := bind_success run
  erw [bind_ok] at run
  rw [push_bytes _ _ _ _ run, push_value push]
  simp

theorem x86_add_result (x y : BitVec 64) :
    NativeX86.addResult .q x y = alu .Add x y := by
  change (x + y) &&& BitVec.allOnes 64 = x + y
  exact BitVec.and_allOnes

-- Decode the arithmetic operation after operand loads. The surrounding
-- register-file loads, stores and PC advance are represented at BPF level.
def x86AddStep (bytes : List Std.U8) (s : State) (dst : Std.U8) (arg : Arg) :
    Option State :=
  if bytes = [72#u8, 1#u8, 200#u8] then
    let x := s.regs dst.val
    let y := operand s arg
    some (writeReg (advance s) dst.val ((NativeX86.addResult .q) x y))
  else none

theorem x86_add_refines_rfc9669 (buf out : Slice Std.U8)
    (run : x86_64.arithmetic buf true .Add = ok out)
    (o : Oracle) (s : State) (dst : Std.U8) (arg : Arg) (live : s.halted = false) :
    x86AddStep (out.val.drop buf.val.length) s dst arg =
      some (EbpfSem.step o s (.Arithmetic true .Add dst arg)) := by
  rw [x86_add_encoding buf out run]
  simp [x86AddStep, EbpfSem.step, live, x86_add_result]

end VerifiedBpf
