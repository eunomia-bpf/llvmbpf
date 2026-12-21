//! Compile native eBPF objects without executing the program.
//!
//! The VM checks instruction structure but does not verify memory accesses.
//! Loading native code and executing a program require a trusted caller.
//!
//! ```
//! use llvmbpf::{Error, LlvmBpfVm};
//!
//! # fn main() -> Result<(), Error> {
//! let mut vm = LlvmBpfVm::new()?;
//! // r0 = 42, exit (little-endian eBPF)
//! let code = vec![0xb7, 0, 0, 0, 42, 0, 0, 0, 0x95, 0, 0, 0, 0, 0, 0, 0];
//! vm.load_code(&code)?;
//! let elf = vm.compile_aot()?;
//! assert!(elf.starts_with(b"\x7fELF"));
//! # Ok(())
//! # }
//! ```

mod ffi;

use std::ffi::{c_void, CStr};
use std::fmt;
use std::ptr::{self, NonNull};

/// Native object bytes owned by the caller, independent of the source VM.
pub type AotObject = Vec<u8>;

/// Helpers must accept any five register values and must not panic.
pub type HelperFn = extern "C" fn(u64, u64, u64, u64, u64) -> u64;

/// Registration copies the name. The function is retained by the VM.
pub struct HelperEntry<'a> {
    pub index: u32,
    pub name: &'a CStr,
    pub function: HelperFn,
}

/// Optional relocation callbacks. They must accept arbitrary inputs without
/// panicking. AOT resolves map handles during compilation and calls map_val
/// at execution time. JIT resolves both during compilation.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct LddwHandlers {
    pub map_by_fd: Option<extern "C" fn(u32) -> u64>,
    pub map_by_idx: Option<extern "C" fn(u32) -> u64>,
    pub map_val: Option<extern "C" fn(u64) -> u64>,
    pub var_addr: Option<extern "C" fn(u32) -> u64>,
    pub code_addr: Option<extern "C" fn(u32) -> u64>,
}

/// A negative native status and an owned diagnostic.
#[derive(Debug)]
pub struct Error {
    pub code: i32,
    pub message: String,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.message, self.code)
    }
}

impl std::error::Error for Error {}

fn call(f: impl FnOnce(*mut ffi::Diagnostic) -> i32) -> Result<(), Error> {
    let mut diagnostic = ffi::Diagnostic { message: [0; 512] };
    let code = f(&mut diagnostic);
    if code == 0 {
        return Ok(());
    }
    let bytes = &diagnostic.message;
    let len = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    Err(Error {
        code,
        message: String::from_utf8_lossy(&bytes[..len]).into_owned(),
    })
}

/// An exclusively owned VM. Native entry points never escape this handle.
/// After linking, create another VM to change helpers or replace the program.
pub struct LlvmBpfVm(NonNull<c_void>);

impl LlvmBpfVm {
    pub fn new() -> Result<Self, Error> {
        let mut vm = ptr::null_mut();
        // SAFETY: both output slots are writable for the duration of the call.
        call(|err| unsafe { ffi::llvmbpf_create(&mut vm, err) })?;
        Ok(Self(
            NonNull::new(vm).expect("successful creation returned null"),
        ))
    }

    /// Register an external function before compilation or object loading.
    pub fn register_external_function(&mut self, entry: HelperEntry<'_>) -> Result<(), Error> {
        // SAFETY: the name is NUL-terminated and copied, and the function is static.
        call(|err| unsafe {
            ffi::llvmbpf_register_helper(
                self.0.as_ptr(),
                entry.index,
                entry.name.as_ptr(),
                entry.function,
                err,
            )
        })
    }

    pub fn set_lddw_handlers(&mut self, handlers: LddwHandlers) -> Result<(), Error> {
        // SAFETY: the VM copies the nullable function pointers by value.
        call(|err| unsafe { ffi::llvmbpf_set_lddw_handlers(self.0.as_ptr(), handlers, err) })
    }

    /// Copy up to one million native-endian instructions. The address must
    /// be four-byte aligned and the length a nonzero multiple of eight.
    pub fn load_code(&mut self, code: &[u8]) -> Result<(), Error> {
        // SAFETY: the native side validates alignment and copies the slice.
        call(|err| unsafe {
            ffi::llvmbpf_load_code(self.0.as_ptr(), code.as_ptr(), code.len(), err)
        })
    }

    /// Produce a native relocatable object suitable for copying to shared memory.
    pub fn compile_aot(&mut self) -> Result<AotObject, Error> {
        let mut data = ptr::null();
        let mut len = 0;
        // SAFETY: on success the VM owns a nonempty contiguous vector. Copy it
        // while exclusively borrowing the VM, before the next native call.
        unsafe {
            call(|err| ffi::llvmbpf_compile_aot(self.0.as_ptr(), &mut data, &mut len, err))?;
            Ok(std::slice::from_raw_parts(data, len).to_vec())
        }
    }

    /// Compile and cache the program without invoking its entry point.
    pub fn compile(&mut self) -> Result<(), Error> {
        // SAFETY: exclusive access to the live handle, no entry pointer escapes.
        call(|err| unsafe { ffi::llvmbpf_compile(self.0.as_ptr(), err) })
    }

    /// Copy and link a trusted native object.
    ///
    /// # Safety
    /// The object must be intact, trusted, built for this host and compatible
    /// with the VM entry point, helpers and relocation callbacks. Native linking
    /// can run code. Verify shared-memory contents before calling this method.
    pub unsafe fn load_aot_object(&mut self, object: &[u8]) -> Result<(), Error> {
        // SAFETY: the caller guarantees object validity and the VM copies it.
        call(|err| unsafe {
            ffi::llvmbpf_load_aot_object(self.0.as_ptr(), object.as_ptr(), object.len(), err)
        })
    }

    /// Execute after a successful [`compile`](Self::compile) or
    /// [`load_aot_object`](Self::load_aot_object). Otherwise returns `-EINVAL`.
    /// This call never compiles or touches `errno`. Changes made by the
    /// program or its helpers remain visible to the caller.
    ///
    /// # Safety
    /// Verify the program and callbacks for this exact memory region, including
    /// alignment, initialization, bounds, stack and call depth, aliasing and
    /// the lifetime of relocated addresses. They must not retain memory pointers,
    /// unwind, reenter the VM or violate Rust's memory safety rules.
    pub unsafe fn exec(&mut self, mem: &mut [u8]) -> Result<u64, Error> {
        let mut result = 0;
        let data = if mem.is_empty() {
            ptr::null_mut()
        } else {
            mem.as_mut_ptr().cast()
        };
        // SAFETY: the caller guarantees valid execution. Both borrows are exclusive.
        call(|err| unsafe {
            ffi::llvmbpf_exec(self.0.as_ptr(), data, mem.len(), &mut result, err)
        })?;
        Ok(result)
    }
}

impl Drop for LlvmBpfVm {
    fn drop(&mut self) {
        // SAFETY: this is the unique owner. Destruction accepts a null diagnostic.
        unsafe { ffi::llvmbpf_destroy(self.0.as_ptr(), ptr::null_mut()) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn null_arguments_return_diagnostics() {
        // SAFETY: the ABI explicitly checks for missing input and output pointers.
        unsafe {
            let error = call(|err| ffi::llvmbpf_create(ptr::null_mut(), err)).unwrap_err();
            assert!(error.code < 0);
            assert!(!error.message.is_empty());
            let vm = LlvmBpfVm::new().unwrap();
            let error =
                call(|err| ffi::llvmbpf_load_code(vm.0.as_ptr(), ptr::null(), 8, err)).unwrap_err();
            assert!(error.code < 0);
            assert!(!error.message.is_empty());
        }
    }

    #[test]
    fn diagnostics_outlive_the_vm() {
        let error = LlvmBpfVm::new().unwrap().compile_aot().unwrap_err();
        assert!(error.code < 0);
        assert!(error.to_string().contains("No instructions"));
    }
}
