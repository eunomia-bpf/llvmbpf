-- Machine-checked MIR call-ordering (`Requires`) and guard-polarity (`GuardedBy`)
-- proofs on the unsafe OS/FFI/ELF/LLVM boundary functions.
-- `GuardedBy` proves BOTH call ordering AND that a failing guard return value
-- (`false`/`None`/`is_null = true`) makes the guarded FFI call unreachable.
import VerifiedBpf.Runtime

namespace VerifiedBpf

open Flow Flow.Runtime

private theorem requires_of_cut (f : Body) (pc : Nat) (ev req : String) (region : List Nat)
    (hev : (f.code[pc]?).map Block.event = some ev)
    (hcut : cut f req pc region = true) : Requires f pc ev req :=
  ⟨hev, fun _ path => Flow.precedes f req pc region hcut path⟩

private theorem guarded_of_certs (f : Body) (pc : Nat) (ev guardEv : String) (badOutcome : Nat)
    (cutReg : List Nat) (guardReg : List (Nat × Option Nat))
    (hev : (f.code[pc]?).map Block.event = some ev)
    (hcut : cut f guardEv pc cutReg = true)
    (hguard : guardUnreachable f guardEv badOutcome pc guardReg = true) :
    GuardedBy f pc ev guardEv badOutcome :=
  ⟨⟨hev, fun _ path => Flow.precedes f guardEv pc cutReg hcut path⟩,
   fun _ _ path => Flow.guard_blocks_forbidden f guardEv badOutcome pc guardReg hguard path⟩

theorem rt_load_validates_before_slice :
    Requires «llvmbpf_runtime_sys_llvmbpf_rt_load» 4 "core::slice::raw::from_raw_parts" "llvmbpf_runtime::loader::valid_c_load_args" :=
  requires_of_cut _ _ _ _ [0, 1, 2, 22] (by decide +kernel) (by decide +kernel)

theorem rt_load_slices_before_load :
    Requires «llvmbpf_runtime_sys_llvmbpf_rt_load» 5 "llvmbpf_runtime::sys::load" "core::slice::raw::from_raw_parts" :=
  requires_of_cut _ _ _ _ [0, 1, 2, 3, 4, 20, 21, 22] (by decide +kernel) (by decide +kernel)

theorem rt_load_loads_before_out_write :
    Requires «llvmbpf_runtime_sys_llvmbpf_rt_load» 8 "core::ptr::mut_ptr::write" "llvmbpf_runtime::sys::load" :=
  requires_of_cut _ _ _ _ [0, 1, 2, 3, 4, 5, 20, 21, 22] (by decide +kernel) (by decide +kernel)

theorem rt_exec_null_checks_before_exec :
    Requires «llvmbpf_runtime_sys_llvmbpf_rt_exec» 4 "llvmbpf_runtime::loader::exec_image" "core::ptr::const_ptr::as_ref" :=
  requires_of_cut _ _ _ _ [0] (by decide +kernel) (by decide +kernel)

theorem rt_unload_null_checks_before_replace :
    Requires «llvmbpf_runtime_sys_llvmbpf_rt_unload» 4 "core::ptr::mut_ptr::replace" "core::ptr::mut_ptr::is_null" :=
  requires_of_cut _ _ _ _ [0] (by decide +kernel) (by decide +kernel)

theorem rt_unload_replaces_before_drop :
    Requires «llvmbpf_runtime_sys_llvmbpf_rt_unload» 5 "core::mem::drop" "core::ptr::mut_ptr::replace" :=
  requires_of_cut _ _ _ _ [0, 1, 2, 3, 4, 7, 12] (by decide +kernel) (by decide +kernel)

theorem rt_drop_zeroes_before_unload :
    Requires «llvmbpf_runtime_sys_drop» 6 "llvmbpf_runtime::loader::unload_image" "core::mem::replace" :=
  requires_of_cut _ _ _ _ [0] (by decide +kernel) (by decide +kernel)

theorem c_emit_validates_before_slice :
    Requires «llvmbpf_compiler_sys_llvmbpf_emit_with_options» 4 "core::slice::raw::from_raw_parts" "llvmbpf_compiler::pipeline::valid_c_emit_args" :=
  requires_of_cut _ _ _ _ [0, 1, 2, 43] (by decide +kernel) (by decide +kernel)

theorem c_compile_aot_checks_arch_before_emit :
    Requires «llvmbpf_compiler_sys_llvmbpf_compile_aot» 3 "llvmbpf_compiler::sys::llvmbpf_emit_with_options" "llvmbpf_compiler::pipeline::valid_c_compile_aot_arch" :=
  requires_of_cut _ _ _ _ [0] (by decide +kernel) (by decide +kernel)

theorem c_free_null_checks_before_from_raw :
    Requires «llvmbpf_compiler_sys_llvmbpf_compiler_free» 4 "alloc::boxed::from_raw" "core::ptr::mut_ptr::is_null" :=
  requires_of_cut _ _ _ _ [0] (by decide +kernel) (by decide +kernel)

theorem c_free_from_raw_before_drop :
    Requires «llvmbpf_compiler_sys_llvmbpf_compiler_free» 5 "core::mem::drop" "alloc::boxed::from_raw" :=
  requires_of_cut _ _ _ _ [0, 1, 2, 3, 4, 7, 10] (by decide +kernel) (by decide +kernel)

theorem emit_ir_decodes_before_emit :
    Requires «llvmbpf_compiler_sys_emit_llvm_ir» 6 "llvmbpf_compiler::ir_emit::emit_ir_with" "llvmbpf_compiler::core::decode_program" :=
  requires_of_cut _ _ _ _ [0] (by decide +kernel) (by decide +kernel)

theorem emit_ir_opts_decodes_before_emit :
    Requires «llvmbpf_compiler_sys_emit_llvm_ir_with_options» 6 "llvmbpf_compiler::ir_emit::emit_ir_with" "llvmbpf_compiler::core::decode_program" :=
  requires_of_cut _ _ _ _ [0] (by decide +kernel) (by decide +kernel)

theorem compile_plans_before_llvm_emit :
    Requires «llvmbpf_compiler_sys_compile» 11 "llvmbpf_compiler::object::emit" "llvmbpf_compiler::pipeline::compile_plan" :=
  requires_of_cut _ _ _ _ [0, 1, 92] (by decide +kernel) (by decide +kernel)

theorem compile_plans_before_aot_pipeline :
    Requires «llvmbpf_compiler_sys_compile» 33 "llvmbpf_compiler::pipeline::run_aot_pipeline" "llvmbpf_compiler::pipeline::compile_plan" :=
  requires_of_cut _ _ _ _ [0, 1, 92] (by decide +kernel) (by decide +kernel)

theorem object_emit_inits_api_before_emit :
    Requires «llvmbpf_compiler_object_emit» 7 "llvmbpf_compiler::pipeline::emit_object_with" "std::sync::once_lock::get_or_init" :=
  requires_of_cut _ _ _ _ [0] (by decide +kernel) (by decide +kernel)

theorem object_emit_obj_null_checks_before_slice :
    Requires «llvmbpf_compiler_object_emit_obj» 25 "core::slice::raw::from_raw_parts" "core::ptr::const_ptr::is_null" :=
  requires_of_cut _ _ _ _ [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 20, 28, 29, 30, 31, 32, 33, 34, 35] (by decide +kernel) (by decide +kernel)

theorem object_library_builds_candidates_before_probe :
    Requires «llvmbpf_compiler_object_library» 3 "llvmbpf_compiler::pipeline::probe_llvm_library" "llvmbpf_compiler::object::candidate_paths" :=
  requires_of_cut _ _ _ _ [0] (by decide +kernel) (by decide +kernel)

theorem object_open_candidate_bounds_checks_before_dlopen :
    Requires «llvmbpf_compiler_object_open_candidate» 18 "llvmbpf_compiler::object::dlopen" "core::slice::get" :=
  requires_of_cut _ _ _ _ [0, 1, 40] (by decide +kernel) (by decide +kernel)

theorem object_record_err_null_checks_before_cstr :
    Requires «llvmbpf_compiler_object_record_err» 10 "core::ffi::c_str::from_ptr" "core::ptr::mut_ptr::is_null" :=
  requires_of_cut _ _ _ _ [0] (by decide +kernel) (by decide +kernel)

theorem object_load_dlsym_before_null_check :
    Requires «llvmbpf_compiler_object_load_call» 2 "core::ptr::mut_ptr::is_null" "llvmbpf_compiler::object::dlsym" :=
  requires_of_cut _ _ _ _ [0, 1, 18] (by decide +kernel) (by decide +kernel)

theorem object_load_null_check_before_dlclose :
    Requires «llvmbpf_compiler_object_load_call» 4 "llvmbpf_compiler::object::dlclose" "core::ptr::mut_ptr::is_null" :=
  requires_of_cut _ _ _ _ [0, 1, 2, 18] (by decide +kernel) (by decide +kernel)

theorem cli_run_image_loads_before_exec :
    Requires «llvmbpf_app_run_image» 11 "llvmbpf_runtime::sys::llvmbpf_rt_exec" "llvmbpf_runtime::sys::load" :=
  requires_of_cut _ _ _ _ [0, 1, 27] (by decide +kernel) (by decide +kernel)

theorem plugin_run_native_loads_before_exec :
    Requires «llvmbpf_conformance_plugin_app_run_native» 13 "llvmbpf_runtime::sys::llvmbpf_rt_exec" "llvmbpf_runtime::sys::load" :=
  requires_of_cut _ _ _ _ [0, 1, 29] (by decide +kernel) (by decide +kernel)

theorem rt_load_guard_gates_slice :
    GuardedBy «llvmbpf_runtime_sys_llvmbpf_rt_load» 4 "core::slice::raw::from_raw_parts" "llvmbpf_runtime::loader::valid_c_load_args" 0 :=
  guarded_of_certs _ _ _ _ _ [0, 1, 2, 22] [(0, none), (1, none), (2, none), (3, some 5), (20, some 5), (21, none), (22, none)] (by decide +kernel) (by decide +kernel) (by decide +kernel)

theorem rt_load_some_gates_out_write :
    GuardedBy «llvmbpf_runtime_sys_llvmbpf_rt_load» 8 "core::ptr::mut_ptr::write" "llvmbpf_runtime::sys::load" 0 :=
  guarded_of_certs _ _ _ _ _ [0, 1, 2, 3, 4, 5, 20, 21, 22] [(0, none), (1, none), (2, none), (3, none), (4, none), (5, none), (6, some 13), (7, some 13), (11, some 13), (12, some 13), (20, none), (21, none), (22, none), (22, some 13)] (by decide +kernel) (by decide +kernel) (by decide +kernel)

theorem rt_exec_as_ref_some_gates_exec :
    GuardedBy «llvmbpf_runtime_sys_llvmbpf_rt_exec» 4 "llvmbpf_runtime::loader::exec_image" "core::ptr::const_ptr::as_ref" 0 :=
  guarded_of_certs _ _ _ _ _ [0] [(0, none), (1, some 6), (6, some 6), (7, none), (8, none)] (by decide +kernel) (by decide +kernel) (by decide +kernel)

theorem rt_unload_non_null_gates_replace :
    GuardedBy «llvmbpf_runtime_sys_llvmbpf_rt_unload» 4 "core::ptr::mut_ptr::replace" "core::ptr::mut_ptr::is_null" 1 :=
  guarded_of_certs _ _ _ _ _ [0] [(0, none), (1, some 2), (2, some 2), (7, some 2), (12, none)] (by decide +kernel) (by decide +kernel) (by decide +kernel)

theorem c_emit_guard_gates_slice :
    GuardedBy «llvmbpf_compiler_sys_llvmbpf_emit_with_options» 4 "core::slice::raw::from_raw_parts" "llvmbpf_compiler::pipeline::valid_c_emit_args" 0 :=
  guarded_of_certs _ _ _ _ _ [0, 1, 2, 43] [(0, none), (1, none), (2, none), (3, some 6), (41, some 6), (42, none), (43, none)] (by decide +kernel) (by decide +kernel) (by decide +kernel)

theorem c_compile_aot_arch_gates_emit :
    GuardedBy «llvmbpf_compiler_sys_llvmbpf_compile_aot» 3 "llvmbpf_compiler::sys::llvmbpf_emit_with_options" "llvmbpf_compiler::pipeline::valid_c_compile_aot_arch" 0 :=
  guarded_of_certs _ _ _ _ _ [0] [(0, none), (1, some 5), (5, some 5), (6, none), (7, none)] (by decide +kernel) (by decide +kernel) (by decide +kernel)

theorem c_free_non_null_gates_from_raw :
    GuardedBy «llvmbpf_compiler_sys_llvmbpf_compiler_free» 4 "alloc::boxed::from_raw" "core::ptr::mut_ptr::is_null" 1 :=
  guarded_of_certs _ _ _ _ _ [0] [(0, none), (1, some 2), (2, some 2), (7, some 2), (10, none)] (by decide +kernel) (by decide +kernel) (by decide +kernel)

theorem object_emit_obj_non_null_gates_slice :
    GuardedBy «llvmbpf_compiler_object_emit_obj» 25 "core::slice::raw::from_raw_parts" "core::ptr::const_ptr::is_null" 1 :=
  guarded_of_certs _ _ _ _ _ [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 20, 28, 29, 30, 31, 32, 33, 34, 35] [(0, none), (1, none), (2, none), (3, none), (4, none), (5, none), (6, none), (7, none), (8, none), (9, none), (10, none), (11, none), (12, none), (13, some 35), (14, some 35), (15, some 35), (16, some 35), (17, some 35), (18, some 35), (19, some 35), (20, none), (21, some 35), (22, some 35), (23, some 35), (28, none), (29, none), (30, none), (31, none), (32, none), (33, none), (34, none), (35, none), (35, some 35)] (by decide +kernel) (by decide +kernel) (by decide +kernel)

theorem object_record_err_non_null_gates_cstr :
    GuardedBy «llvmbpf_compiler_object_record_err» 10 "core::ffi::c_str::from_ptr" "core::ptr::mut_ptr::is_null" 1 :=
  guarded_of_certs _ _ _ _ _ [0] [(0, none), (1, some 4), (2, some 4), (3, some 4), (4, some 4), (5, some 4), (6, some 4), (7, some 4), (8, some 4), (9, some 4), (19, some 4), (27, none), (27, some 4)] (by decide +kernel) (by decide +kernel) (by decide +kernel)

theorem object_load_null_gates_dlclose :
    GuardedBy «llvmbpf_compiler_object_load_call» 4 "llvmbpf_compiler::object::dlclose" "core::ptr::mut_ptr::is_null" 0 :=
  guarded_of_certs _ _ _ _ _ [0, 1, 2, 18] [(0, none), (1, none), (2, none), (3, some 8), (16, some 8), (17, none), (18, none)] (by decide +kernel) (by decide +kernel) (by decide +kernel)

end VerifiedBpf
