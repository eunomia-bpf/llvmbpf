use crate::{
    exec_image, load_image, unload_image, valid_c_load_args, LoadedImage, Phase, RuntimeOs,
};
use core::{
    ffi::c_void,
    mem,
    ptr::{self, NonNull},
    slice,
};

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
    unsafe {
        asm!("mrs {}, ctr_el0", out(reg) ctr);
    }
    let end = base as usize + size;
    let d = 4 << ((ctr >> 16) & 15);
    let i = 4 << (ctr & 15);
    for p in (base as usize..end).step_by(d) {
        unsafe {
            asm!("dc cvau, {}", in(reg) p);
        }
    }
    unsafe {
        asm!("dsb ish");
    }
    for p in (base as usize..end).step_by(i) {
        unsafe {
            asm!("ic ivau, {}", in(reg) p);
        }
    }
    unsafe {
        asm!("dsb ish", "isb");
    }
}

struct LinuxMapping {
    base: NonNull<u8>,
    len: usize,
    writable: bool,
}

impl LinuxMapping {
    /// # Safety
    /// If `base` is non-null and `len > 0`, `[base, base + len)` must be an active anonymous
    /// mapping created by `LinuxOs::mmap_rw` with writability matching `writable`.
    unsafe fn from_raw_parts(base: *mut u8, len: usize, writable: bool) -> Option<Self> {
        if len == 0 {
            return None;
        }
        NonNull::new(base).map(|base| Self {
            base,
            len,
            writable,
        })
    }
}

struct LinuxExecArgs {
    data: *mut c_void,
    len: usize,
    env: *const Env,
}

impl LinuxExecArgs {
    /// # Safety
    /// The executed image must contain trusted native code valid for `(data, len, env)`, and all
    /// memory, helper, and table pointers reachable by that code must remain valid for the call.
    unsafe fn new(data: *mut c_void, len: usize, env: *const Env) -> Self {
        Self { data, len, env }
    }
}

struct LinuxOs;

impl RuntimeOs for LinuxOs {
    type Mapping = LinuxMapping;
    type ExecArgs = LinuxExecArgs;

    fn page_size(&self) -> usize {
        unsafe { getpagesize() as usize }
    }
    fn mmap_rw(&mut self, len: usize) -> Option<LinuxMapping> {
        if len == 0 {
            return None;
        }
        let p = unsafe { mmap(ptr::null_mut(), len, 3, 0x22, -1, 0) };
        if p as usize == usize::MAX {
            return None;
        }
        NonNull::new(p).map(|base| LinuxMapping {
            base,
            len,
            writable: true,
        })
    }
    fn copy_code(&mut self, mapping: &mut LinuxMapping, bytes: &[u8], offset: usize, size: usize) {
        if !mapping.writable || size > mapping.len {
            return;
        }
        let Some(end) = offset.checked_add(size) else {
            return;
        };
        let Some(src) = bytes.get(offset..end) else {
            return;
        };
        unsafe {
            ptr::copy_nonoverlapping(src.as_ptr(), mapping.base.as_ptr(), size);
        }
    }
    fn mprotect_rx(&mut self, mapping: &mut LinuxMapping, len: usize) -> i32 {
        if len != mapping.len {
            return -1;
        }
        let rc = unsafe { mprotect(mapping.base.as_ptr(), mapping.len, 5) };
        if rc == 0 {
            mapping.writable = false;
        }
        rc
    }
    fn sync_icache(&mut self, mapping: &LinuxMapping, size: usize) {
        if size > mapping.len {
            return;
        }
        #[cfg(target_arch = "aarch64")]
        unsafe {
            sync(mapping.base.as_ptr(), size);
        }
        #[cfg(not(target_arch = "aarch64"))]
        let _ = (mapping, size);
    }
    fn munmap(&mut self, mapping: LinuxMapping, _len: usize) -> i32 {
        unsafe { munmap(mapping.base.as_ptr(), mapping.len) }
    }
    fn exec_entry(&mut self, mapping: &LinuxMapping, entry: usize, args: LinuxExecArgs) -> u64 {
        if mapping.writable || entry >= mapping.len {
            return 0;
        }
        unsafe {
            let f: unsafe extern "C" fn(*mut c_void, usize, *const Env) -> u64 =
                mem::transmute(mapping.base.as_ptr().add(entry));
            #[cfg(target_arch = "aarch64")]
            core::arch::asm!("isb");
            f(args.data, args.len, args.env)
        }
    }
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
    pub fn load(bytes: &[u8], max: usize) -> Option<Self> {
        #[cfg(target_arch = "aarch64")]
        let arch = 2;
        #[cfg(target_arch = "x86_64")]
        let arch = 1;
        let mut os = LinuxOs;
        let loaded = load_image(&mut os, bytes, arch, max)?;
        let mapping = loaded.mapping?;
        Some(Self {
            base: mapping.base.as_ptr(),
            mapped: loaded.mapped,
            entry: loaded.entry,
            phase: loaded.phase,
        })
    }
}

impl Drop for Image {
    fn drop(&mut self) {
        let mut os = LinuxOs;
        let phase = mem::replace(&mut self.phase, Phase::Unmapped);
        let base = mem::replace(&mut self.base, ptr::null_mut());
        let mapped = mem::replace(&mut self.mapped, 0);
        let entry = mem::replace(&mut self.entry, 0);
        let current = LoadedImage {
            mapping: unsafe { LinuxMapping::from_raw_parts(base, mapped, false) },
            mapped,
            entry,
            phase,
        };
        let _ = unload_image(&mut os, current);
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
    if !valid_c_load_args(!input.is_null(), len, !out.is_null()) {
        return -1;
    }
    match Image::load(unsafe { slice::from_raw_parts(input, len) }, max) {
        Some(image) => {
            unsafe { out.write(image) };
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
    let Some(image) = (unsafe { image.as_ref() }) else {
        return 0;
    };
    let mut os = LinuxOs;
    let phase = image.phase;
    let view = LoadedImage {
        mapping: unsafe { LinuxMapping::from_raw_parts(image.base, image.mapped, false) },
        mapped: image.mapped,
        entry: image.entry,
        phase,
    };
    let args = unsafe { LinuxExecArgs::new(data, len, env) };
    exec_image(&mut os, &view, args)
}

/// # Safety
/// Pass a successfully loaded image exactly once, after all users finish.
#[no_mangle]
pub unsafe extern "C" fn llvmbpf_rt_unload(image: *mut Image) {
    if !image.is_null() {
        drop(unsafe {
            image.replace(Image {
                base: ptr::null_mut(),
                mapped: 0,
                entry: 0,
                phase: Phase::Unmapped,
            })
        });
    }
}
