import VerifiedBpf.Refinement
import VerifiedBpf.RuntimeProofs

open CoreModels Aeneas Aeneas.Std RustM llvmbpf_runtime_core
open CoreModels.core.option.Option
namespace VerifiedBpf

-- Combines the extracted loader checks with the register-level semantics.
-- The binding between a native payload and its source program is trusted.
theorem checked_execution (bytes : Slice Std.U8) (arch : Std.U32)
    (limit page : Std.Usize) (image : Layout) (before after : Phase) (event : Event)
    (loaded : parse bytes arch limit page = ok (Some image))
    (changed : transition before event = ok (Some after))
    (ready : can_exec after = ok true)
    (o : Oracle) (program : Nat → Instruction) (s : State) (n : Nat)
    (safe : safeTrace o program s n) :
    image.entry < image.size ∧ image.size ≤ limit ∧
    event = .Sync ∧ after = .Executable ∧ writable after = false ∧
    blockSteps o program s n = PoisonOr.value (ebpf_steps o program s n) := by
  obtain ⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, hr, _⟩ :=
    parse_sound _ _ _ _ _ loaded
  obtain ⟨_, hm, he, _⟩ := range_sound _ _ _ _ _ hr
  obtain ⟨_, sync, done⟩ := exec_requires_sync _ _ _ changed ready
  exact ⟨he, hm, sync, done, by rw [done]; rfl, block_trace_refinement _ _ _ _ safe⟩

end VerifiedBpf
