import VerifiedBpf.NativeX86
import VerifiedBpf.NativeArm64
import VerifiedBpf.CallFrames
import VerifiedBpf.WeakMemory

open CoreModels Aeneas Aeneas.Std RustM llvmbpf_runtime_core llvmbpf_compiler_core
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
    (o : Oracle) (source : Slice Std.U8) (program : llvmbpf_compiler_core.Module) (s : State) (n : Nat)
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

-- A target must discharge this simulation for the instruction at each BPF
-- boundary. Intermediate CPU states need not correspond to a BPF state.
def BlockSimulation {Cpu : Type} (step : Cpu → Cpu → Prop) (rep : State → Cpu → Prop)
    (o : Oracle) (m : llvmbpf_compiler_core.Module) : Prop :=
  ∀ s c i, rep s c → s.halted = false → fetch m s.pc = some i → permitted o s i →
    ∃ d, Relation.TransGen step c d ∧ rep (EbpfSem.step o s i) d

theorem simulate_blocks {Cpu : Type} (step : Cpu → Cpu → Prop) (rep : State → Cpu → Prop)
    (o : Oracle) (m : llvmbpf_compiler_core.Module) (simulation : BlockSimulation step rep o m)
    (s : State) (c : Cpu) (initial : rep s c) (n : Nat) (safe : safeTrace o m s n) :
    ∃ d, Relation.ReflTransGen step c d ∧ rep (ebpfSteps o m s n) d := by
  induction n generalizing s c with
  | zero => exact ⟨c, .refl, initial⟩
  | succ n ih =>
    cases live : s.halted
    · obtain ⟨i, atPc, access, rest⟩ := safe live
      obtain ⟨d, first, next⟩ := simulation s c i initial live atPc access
      obtain ⟨last, tail, finalRep⟩ := ih _ _ next rest
      simp only [ebpfSteps, live, Bool.false_eq_true, ite_false, atPc]
      exact ⟨last, first.to_reflTransGen.trans tail, finalRep⟩
    · simp only [ebpfSteps, live, ite_true]
      exact ⟨c, .refl, initial⟩

-- Conditional composition. The target-specific BlockSimulation premise
-- is a separate obligation from acceptance by the instruction decoder.
theorem zero_llvm_end_to_end_refines {Cpu : Type}
    (arch : Std.U32) (source image : Slice Std.U8)
    (compiled : (if arch = 1#u32 then native.compile_native_x86_64 source
      else native.compile_native_aarch64 source) = ok (some image))
    (limit page : Std.Usize) (layout : Layout) (phase : Phase) (events : List Event)
    (loaded : parse image arch limit page = ok (some layout))
    (path : phases events phase) (ready : can_exec phase = ok true)
    (g : History) (pub : Publication g (if arch = 1#u32 then .tso else .arm) layout.size.val)
    (reader : Reader g pub) (protocol : Protocol pub reader)
    (copy : ∀ i : Fin layout.size.val, image.val[32+i.val]? = some ⟨pub.bytes i⟩)
    (o : Oracle) (m : llvmbpf_compiler_core.Module) (s : State) (n : Nat)
    (decoded : decode_program source = ok (some m)) (safe : safeTrace o m s n)
    (isa : Std.U32 → (Fin layout.size.val → BitVec 8) → Cpu → Cpu → Prop)
    (rep : State → Cpu → Prop) (c : Cpu) (initial : rep s c)
    (simulation : BlockSimulation (isa arch pub.bytes) rep o m) :
    (∃ code, Payload image code ∧ llvmbpf_runtime_core.validator.verify_native
      arch code 0#usize = ok true) ∧
    (∃ prior, events = .Sync :: .Protect :: .Map :: prior ∧ phases prior .Unmapped) ∧
    phase = .Executable ∧ writable phase = false ∧
    g.value layout.size.val (g.source layout.size.val reader.run) = 5 ∧
    (∀ i : Fin layout.size.val, g.value i.val (g.source i.val reader.run) = (pub.bytes i).toNat) ∧
    Listing source m.ops.val m.slots.val ∧ RawTrace source o s n (ebpfSteps o m s n) ∧
    ∃ d, Relation.ReflTransGen (isa arch pub.bytes) c d ∧ rep (ebpfSteps o m s n) d := by
  obtain ⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, header, _⟩ :=
    parse_sound _ _ _ _ _ loaded
  obtain ⟨_, _, _, alternatives⟩ := header_sound _ _ _ _ _ header
  obtain ⟨rx, seen⟩ := publication_safe pub reader protocol
  obtain ⟨valid, trace, _⟩ := raw_bytes_end_to_end_refines o s source m decoded n safe
  have done : phase = .Executable := by
    cases phase <;> simp [can_exec] at ready ⊢
  have order := publication_order _ _ path ready
  refine ⟨?_, order, done, by rw [done]; rfl, rx, seen, (raw_decode_sound _ _ valid decoded).1, trace,
    simulate_blocks _ _ _ _ simulation s c initial n safe⟩
  rcases alternatives with ⟨rfl, _⟩ | ⟨rfl, _⟩
  · exact x86_emit_passes_native_validator source image (by simpa using compiled)
  · exact arm64_emit_passes_native_validator source image (by simpa using compiled)

end VerifiedBpf
