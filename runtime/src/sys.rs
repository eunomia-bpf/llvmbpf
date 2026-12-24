use crate::{
    exec_image, load_image, unload_image, valid_c_load_args, LoadedImage, Phase, RuntimeOs,
};
use core::{ffi::c_void, mem, ptr, slice};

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

struct LinuxOs;

impl RuntimeOs for LinuxOs {
    fn page_size(&self) -> usize {
        unsafe { getpagesize() as usize }
    }
    fn mmap_rw(&mut self, len: usize) -> usize {
        unsafe { mmap(ptr::null_mut(), len, 3, 0x22, -1, 0) as usize }
    }
    fn copy_code(&mut self, base: usize, bytes: &[u8], offset: usize, size: usize) {
        unsafe {
            ptr::copy_nonoverlapping(bytes.as_ptr().add(offset), base as *mut u8, size);
        }
    }
    fn mprotect_rx(&mut self, base: usize, len: usize) -> i32 {
        unsafe { mprotect(base as *mut u8, len, 5) }
    }
    fn sync_icache(&mut self, _base: usize, _size: usize) {
        #[cfg(target_arch = "aarch64")]
        unsafe {
            sync(_base as *mut u8, _size);
        }
    }
    fn munmap(&mut self, base: usize, len: usize) -> i32 {
        unsafe { munmap(base as *mut u8, len) }
    }
    fn exec_entry(
        &mut self,
        base: usize,
        entry: usize,
        data: usize,
        len: usize,
        env: usize,
    ) -> u64 {
        unsafe {
            let f: unsafe extern "C" fn(*mut c_void, usize, *const Env) -> u64 =
                mem::transmute((base as *const u8).add(entry));
            #[cfg(target_arch = "aarch64")]
            core::arch::asm!("isb");
            f(data as *mut c_void, len, env as *const Env)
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
        Some(Self {
            base: loaded.base as *mut u8,
            mapped: loaded.mapped,
            entry: loaded.entry,
            phase: loaded.phase,
        })
    }
}

impl Drop for Image {
    fn drop(&mut self) {
        let mut os = LinuxOs;
        let current = LoadedImage {
            base: self.base as usize,
            mapped: self.mapped,
            entry: self.entry,
            phase: mem::replace(&mut self.phase, Phase::Unmapped),
        };
        let cleared = unload_image(&mut os, current);
        self.base = cleared.base as *mut u8;
        self.mapped = cleared.mapped;
        self.entry = cleared.entry;
        self.phase = cleared.phase;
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
        base: image.base as usize,
        mapped: image.mapped,
        entry: image.entry,
        phase,
    };
    exec_image(&mut os, &view, data as usize, len, env as usize)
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
