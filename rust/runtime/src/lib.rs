#![no_std]
//! Linux loader for trusted, self-contained images.
use core::{ffi::c_void, mem, ptr, slice};
use llvmbpf_runtime_core::{can_exec, parse, transition, Event, Phase};

#[cfg(feature = "standalone")]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    unsafe { abort() }
}

#[link(name = "c")]
extern "C" {
    #[cfg(feature = "standalone")]
    fn abort() -> !;
    fn mmap(addr: *mut u8, len: usize, prot: i32, flags: i32, fd: i32, off: i64) -> *mut u8;
    fn mprotect(addr: *mut u8, len: usize, prot: i32) -> i32;
    fn munmap(addr: *mut u8, len: usize) -> i32;
    fn getpagesize() -> i32;
}

#[cfg(target_arch = "aarch64")]
unsafe fn sync(base: *mut u8, size: usize) {
    use core::arch::asm;
    let ctr: usize;
    asm!("mrs {}, ctr_el0", out(reg) ctr);
    let end = base as usize + size;
    let d = 4 << ((ctr >> 16) & 15);
    let i = 4 << (ctr & 15);
    for p in (base as usize..end).step_by(d) {
        asm!("dc cvau, {}", in(reg) p);
    }
    asm!("dsb ish");
    for p in (base as usize..end).step_by(i) {
        asm!("ic ivau, {}", in(reg) p);
    }
    asm!("dsb ish", "isb");
}

pub type Helper = unsafe extern "C" fn(u64, u64, u64, u64, u64) -> u64;
#[repr(C)]
pub struct Env {
    pub helpers: *const Option<Helper>,
    pub helper_count: u32,
    pub lddw_count: u32,
    pub lddw_values: *const u64,
}

#[repr(C)]
pub struct Image {
    base: *mut u8,
    mapped: usize,
    entry: usize,
    phase: Phase,
}

impl Image {
    fn advance(&mut self, event: Event) -> Option<()> {
        self.phase = transition(mem::replace(&mut self.phase, Phase::Unmapped), event)?;
        Some(())
    }

    pub fn load(bytes: &[u8], max: usize) -> Option<Self> {
        Self::map(bytes, max, true)
    }

    /// Compatibility path for authenticated LLVM output, including embedded data.
    pub fn load_trusted_aot(bytes: &[u8], max: usize) -> Option<Self> {
        Self::map(bytes, max, false)
    }

    fn map(bytes: &[u8], max: usize, strict: bool) -> Option<Self> {
        #[cfg(target_arch = "aarch64")]
        let arch = 2;
        #[cfg(target_arch = "x86_64")]
        let arch = 1;
        unsafe {
            let layout = parse(bytes, arch, max, getpagesize() as usize)?;
            let base = mmap(ptr::null_mut(), layout.mapped, 3, 0x22, -1, 0);
            if base as usize == usize::MAX || base.is_null() {
                return None;
            }
            let mut image = Image {
                base,
                mapped: layout.mapped,
                entry: layout.entry,
                phase: Phase::Unmapped,
            };
            image.advance(Event::Map)?;
            ptr::copy_nonoverlapping(bytes.as_ptr().add(32), base, layout.size);
            let code = slice::from_raw_parts(base, layout.size);
            if strict && !llvmbpf_runtime_core::verify_native(arch, code, layout.entry) {
                return None;
            }
            if mprotect(base, layout.mapped, 5) != 0 {
                return None;
            }
            image.advance(Event::Protect)?;
            #[cfg(target_arch = "aarch64")]
            sync(base, layout.size);
            image.advance(Event::Sync)?;
            Some(image)
        }
    }
}

impl Drop for Image {
    fn drop(&mut self) {
        unsafe {
            munmap(self.base, self.mapped);
        }
        let _ = self.advance(Event::Unmap);
    }
}

/// # Safety
/// Input spans len bytes. Out points to fresh, aligned image storage.
#[no_mangle]
pub unsafe extern "C" fn llvmbpf_rt_load(
    input: *const u8,
    len: usize,
    max: usize,
    out: *mut Image,
) -> i32 {
    load(input, len, max, out, true)
}

/// # Safety
/// Same storage rules as llvmbpf_rt_load. Authenticate the LLVM image first.
#[no_mangle]
pub unsafe extern "C" fn llvmbpf_rt_load_trusted_aot(
    input: *const u8,
    len: usize,
    max: usize,
    out: *mut Image,
) -> i32 {
    load(input, len, max, out, false)
}

unsafe fn load(input: *const u8, len: usize, max: usize, out: *mut Image, strict: bool) -> i32 {
    if input.is_null() || len > isize::MAX as usize || out.is_null() {
        return -1;
    }
    match Image::map(slice::from_raw_parts(input, len), max, strict) {
        Some(image) => {
            out.write(image);
            0
        }
        None => -1,
    }
}

/// # Safety
/// Use initialized image storage. Only live images execute. All memory accesses, helper calls and table
/// entries used by the program must be valid for the entire invocation.
#[no_mangle]
pub unsafe extern "C" fn llvmbpf_rt_exec(
    image: *const Image,
    data: *mut c_void,
    len: usize,
    env: *const Env,
) -> u64 {
    let Some(image) = image.as_ref() else {
        return 0;
    };
    if !can_exec(&image.phase) {
        return 0;
    }
    let entry: unsafe extern "C" fn(*mut c_void, usize, *const Env) -> u64 =
        mem::transmute(image.base.add(image.entry));
    #[cfg(target_arch = "aarch64")]
    core::arch::asm!("isb");
    entry(data, len, env)
}

/// # Safety
/// Pass a successfully loaded image exactly once, after all users finish.
#[no_mangle]
pub unsafe extern "C" fn llvmbpf_rt_unload(image: *mut Image) {
    if !image.is_null() {
        drop(image.replace(Image {
            base: ptr::null_mut(),
            mapped: 0,
            entry: 0,
            phase: Phase::Unmapped,
        }));
    }
}
