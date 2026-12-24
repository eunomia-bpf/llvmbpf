import VerifiedBpf.CallFrames
import VerifiedBpf.WeakMemory

open CoreModels Aeneas Aeneas.Std RustM llvmbpf_runtime llvmbpf_runtime.loader llvmbpf_compiler llvmbpf_compiler.core
namespace VerifiedBpf

-- Linking the native payload to the source and implementing the platform
-- ordering rules are external obligations of the toolchain and host.
theorem checked_execution (bytes : Slice Std.U8) (arch : Std.U32)
    (limit page : Std.Usize) (image : Layout) (phase : Phase) (events : List Event)
    (loaded : parse bytes arch limit page = ok (some image))
    (path : phases events phase) (ready : can_exec phase = ok true)
    (g : History) (pub : Publication g (if arch = 1#u32 then .tso else .arm) image.size.val)
    (r : Reader g pub) (protocol : Protocol pub r)
    (copy : ∀ i : Fin image.size.val, bytes.val[32+i.val]? = some ⟨pub.bytes i⟩)
    (o : Oracle) (source : Slice Std.U8) (program : llvmbpf_compiler.core.Module) (s : State) (n : Nat)
    (decoded : decode_program source = ok (some program))
    (safe : safeTrace o program s n) :
    image.entry < image.size ∧ image.size ≤ limit ∧
    (∃ prior, events = .Sync :: .Protect :: .Map :: prior ∧ phases prior .Unmapped) ∧
    phase = .Executable ∧ writable phase = false ∧
    g.value image.size.val (g.source image.size.val r.run) = 5 ∧
    (∀ i : Fin image.size.val, ∃ x : Std.U8, bytes.val[32+i.val]? = some x ∧
      g.value i.val (g.source i.val r.run) = x.val) ∧
    Listing source program.ops.val program.slots.val ∧
    valid_prog source = ok true ∧ RawTrace source o s n (ebpfSteps o program s n) ∧
    runProgram o source s n = ok (.value (ebpfSteps o program s n)) ∧
    (∀ t i, pinnedLower o t i = evalLower o t i) ∧
    (∀ p i, (p,i) ∈ program.ops.val → RawEntry source (p,i) ∧
      (∀ plan, lower_insn i = ok plan → ssaWf plan = true) ∧
      (∀ t : State, t.halted = false → inFrame o i → (EbpfSem.step o t i).regs 10 = t.regs 10)) ∧
    (∀ t u : State, ∀ k, t.halted = false → fetch program t.pc = some (.Local k) →
      Balanced o program (EbpfSem.step o t (.Local k)) u → u.halted = false →
      fetch program u.pc = some .Exit → Restored t u (EbpfSem.step o u .Exit)) := by
  obtain ⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, hr, _⟩ :=
    parse_sound _ _ _ _ _ loaded
  obtain ⟨_, hm, he, _⟩ := range_sound _ _ _ _ _ hr
  obtain ⟨rx, seen⟩ := publication_safe pub r protocol
  obtain ⟨hv, trace, eq, pinned⟩ := raw_bytes_end_to_end_refines o s source program decoded n safe
  have done : phase = .Executable := by
    cases phase <;> simp [can_exec] at ready ⊢
  refine ⟨he, hm, publication_order _ _ path ready, done, by rw [done]; rfl, rx,
    fun i => ⟨_, copy i, seen i⟩, (raw_decode_sound _ _ hv decoded).1, hv, trace, eq, pinned, ?_, ?_⟩
  · intro p i mem
    have raw := (raw_decode_sound _ _ hv decoded).2 _ mem
    exact ⟨raw, lower_ssa i (decoded_operands raw).1, fun t => r10_preserved_by_valid o t raw⟩
  · intro t u k
    exact local_call_preserves_caller_frame

end VerifiedBpf
