use super::{HelperFn, LddwHandlers};
use std::ffi::{c_char, c_int, c_void};

#[repr(C)]
pub struct Diagnostic {
    pub message: [u8; 512],
}

pub type Handle = *mut c_void;

unsafe extern "C" {
    pub fn llvmbpf_create(out: *mut Handle, error: *mut Diagnostic) -> c_int;
    pub fn llvmbpf_destroy(vm: Handle, error: *mut Diagnostic) -> c_int;
    pub fn llvmbpf_register_helper(
        vm: Handle,
        index: u32,
        name: *const c_char,
        helper: HelperFn,
        error: *mut Diagnostic,
    ) -> c_int;
    pub fn llvmbpf_set_lddw_handlers(
        vm: Handle,
        handlers: LddwHandlers,
        error: *mut Diagnostic,
    ) -> c_int;
    pub fn llvmbpf_load_code(
        vm: Handle,
        data: *const u8,
        len: usize,
        error: *mut Diagnostic,
    ) -> c_int;
    pub fn llvmbpf_compile_aot(
        vm: Handle,
        data: *mut *const u8,
        len: *mut usize,
        error: *mut Diagnostic,
    ) -> c_int;
    pub fn llvmbpf_compile(vm: Handle, error: *mut Diagnostic) -> c_int;
    pub fn llvmbpf_load_aot_object(
        vm: Handle,
        data: *const u8,
        len: usize,
        error: *mut Diagnostic,
    ) -> c_int;
    pub fn llvmbpf_exec(
        vm: Handle,
        mem: *mut c_void,
        len: usize,
        result: *mut u64,
        error: *mut Diagnostic,
    ) -> c_int;
}
