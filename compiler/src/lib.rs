#![deny(unsafe_op_in_unsafe_fn)]
extern crate alloc;

pub mod core;
pub mod ir_emit;
pub use crate::core::*;
pub mod pipeline;

#[cfg(not(charon))]
mod object;
#[cfg(not(charon))]
mod sys;
#[cfg(not(charon))]
pub use sys::{
    compile_aot, compile_aot_object, emit_llvm_ir, emit_llvm_ir_with_options, llvmbpf_compile_aot,
    llvmbpf_compiler_free, llvmbpf_emit_llvm_ir, llvmbpf_emit_with_options, Buffer, COptions,
    Options, ARCH_RISCV64,
};
