#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]
//! Linux loader for trusted, self-contained images.

pub mod loader;
pub use crate::loader::*;

#[cfg(not(charon))]
mod sys;
#[cfg(not(charon))]
pub use sys::{llvmbpf_rt_exec, llvmbpf_rt_load, llvmbpf_rt_unload, Env, Helper, Image};
