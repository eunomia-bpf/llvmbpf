import VerifiedBpf.MasterNonDestruction
import VerifiedBpf.StackBounds
import VerifiedBpf.RuntimeLoaderProofs
import VerifiedBpf.PipelineProofs
import VerifiedBpf.RuntimeOrder
import Lean

open Lean

private def sourceModule (env : Environment) (n : Name) : Name :=
  match env.getModuleIdxFor? n with
  | some i => env.header.moduleNames[i.toNat]!
  | none => .anonymous

private def isExtractedMod (m : Name) : Bool :=
  (`LlvmbpfRuntime.Extraction).isPrefixOf m ||
  (`LlvmbpfCompiler.Extraction).isPrefixOf m ||
  (`LlvmbpfCli.Extraction).isPrefixOf m ||
  (`LlvmbpfConformancePlugin.Extraction).isPrefixOf m

private def isExtractedFuns (m : Name) : Bool :=
  m == `LlvmbpfRuntime.Extraction.Funs ||
  m == `LlvmbpfCompiler.Extraction.Funs ||
  m == `LlvmbpfCli.Extraction.Funs ||
  m == `LlvmbpfConformancePlugin.Extraction.Funs

private partial def visit (env : Environment) (seen : NameSet) (n : Name) : NameSet := Id.run do
  if seen.contains n then return seen
  let m := sourceModule env n
  unless (`VerifiedBpf).isPrefixOf m || isExtractedMod m do return seen
  let some info := env.find? n | return seen
  let seen := seen.insert n
  let .defnInfo d := info | return seen
  return d.value.getUsedConstants.foldl (visit env) seen

set_option maxHeartbeats 8000000 in
run_cmd do
  let env ← getEnv
  let mut audited : Nat := 0
  let mut proofs : Nat := 0
  let mut seen : NameSet := {}
  let mut functions : Array Name := #[]
  for (n, info) in env.constants do
    let m := sourceModule env n
    let proof := (`VerifiedBpf).isPrefixOf m
    if proof || isExtractedMod m then
      audited := audited + 1
      for ax in ← Lean.collectAxioms n do
        unless #[`propext, `Classical.choice, `Quot.sound].contains ax do
          throwError "{n} relies on {ax}"
      if !n.isInternal && !n.isImplementationDetail then
        if proof && info.isTheorem && !env.contains n.getPrefix then
          proofs := proofs + 1
          seen := info.type.getUsedConstants.foldl (visit env) seen
        if isExtractedFuns m && info.isDefinition &&
            !n.components.contains `Insts && info.type.getUsedConstants.contains `Aeneas.Std.RustM then
          functions := functions.push n
  let allFunctions := functions.filter fun n =>
    n != `llvmbpf.main && n != `llvmbpf_conformance_plugin.main
  let production := allFunctions.filter fun n =>
    !n.components.any fun c => c.toString.endsWith "_loop" ||
      c.toString.endsWith "_loop0" || c.toString.endsWith "_loop1" ||
      c.toString.endsWith "_loop2" || c.toString.endsWith "_loop3"
  let covered := production.filter seen.contains
  let missing := allFunctions.filter (!seen.contains ·)
  logInfo m!"Audited {audited} declarations, {proofs} theorems; {covered.size}/{production.size} extracted safe-core functions ({allFunctions.size - missing.size}/{allFunctions.size} including loops) reachable from theorem statements"
  if production.isEmpty || proofs == 0 || !missing.isEmpty then
    throwError "Missing proof coverage: {missing}"
