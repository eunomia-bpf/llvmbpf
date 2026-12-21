import VerifiedBpf.Refinement
import VerifiedBpf.RuntimeProofs

open CoreModels Aeneas Aeneas.Std RustM llvmbpf_runtime_core llvmbpf_compiler_core
open CoreModels.core.option.Option
namespace VerifiedBpf

-- Combines the extracted loader checks with the extracted instruction plans.
-- The binding between a native payload and its source program is trusted.
theorem checked_execution (bytes : Slice Std.U8) (arch : Std.U32)
    (limit page : Std.Usize) (image : Layout) (before after : Phase) (event : Event)
    (loaded : parse bytes arch limit page = ok (Some image))
    (changed : transition before event = ok (Some after))
    (ready : can_exec after = ok true)
    (o : Oracle) (source : Slice Std.U8) (program : llvmbpf_compiler_core.Module) (s : State) (n : Nat)
    (decoded : decode_program source = ok (Some program))
    (safe : safeTrace o program s n) :
    image.entry < image.size ∧ image.size ≤ limit ∧
    event = .Sync ∧ after = .Executable ∧ writable after = false ∧
    valid_prog source = ok true ∧
    runProgram o source s n = ok (PoisonOr.value (ebpfSteps o program s n)) := by
  obtain ⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, hr, _⟩ :=
    parse_sound _ _ _ _ _ loaded
  obtain ⟨_, hm, he, _⟩ := range_sound _ _ _ _ _ hr
  obtain ⟨_, sync, done⟩ := exec_requires_sync _ _ _ changed ready
  exact ⟨he, hm, sync, done, by rw [done]; rfl,
    extracted_lower_trace_refines o s source program decoded n safe⟩

end VerifiedBpf
