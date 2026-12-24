//! Relocatable objects are compiled inside the caller. Spawning a child here
//! would deliver SIGCHLD to applications that use it to end tracing.
use crate::pipeline::{emit_object_with, probe_llvm_library, ArchKind, DlProbe, LlvmBackend};
use std::ffi::{c_char, c_void, CStr, CString};
use std::io;
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use std::sync::OnceLock;

type Handle = *mut c_void;
type Str = *const c_char;
type Message = *mut c_char;

unsafe extern "C" {
    fn dlopen(path: Str, flags: i32) -> Handle;
    fn dlsym(lib: Handle, name: Str) -> Handle;
    fn dlclose(lib: Handle) -> i32;
}

const NAMES: &[&str] = &[
    #[cfg(target_os = "macos")]
    "libLLVM.dylib",
    "libLLVM.so",
];

fn collect_adjacent(exe: &Path, out: &mut Vec<PathBuf>) {
    if !exe.is_file() {
        return;
    }
    let Ok(exe) = exe.canonicalize() else { return };
    let Some(dir) = exe.parent().and_then(|p| p.parent()).map(|p| p.join("lib")) else {
        return;
    };
    for name in NAMES {
        out.push(dir.join(name));
    }
    if let Ok(entries) = std::fs::read_dir(&dir) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let s = name.to_string_lossy();
            if s.starts_with("libLLVM-") && s.contains(".so") {
                out.push(entry.path());
            }
        }
    }
}

fn candidate_paths() -> Vec<PathBuf> {
    let mut out = Vec::new();
    let path = std::env::var_os("PATH").unwrap_or_default();
    for dir in std::env::split_paths(&path) {
        collect_adjacent(&dir.join("llc"), &mut out);
    }
    if let Some(cfg) = std::env::var_os("LLVM_CONFIG") {
        for dir in std::env::split_paths(&path) {
            collect_adjacent(&dir.join(&cfg), &mut out);
        }
    }
    for name in NAMES {
        out.push(PathBuf::from(name));
    }
    for v in (15..=20).rev() {
        out.push(PathBuf::from(format!("libLLVM-{v}.so.1")));
    }
    out.push(PathBuf::from("libLLVM.so.1"));
    for v in (15..=20).rev() {
        out.push(PathBuf::from(format!("/usr/lib/llvm-{v}/lib/libLLVM.so")));
    }
    out
}

struct SysDlProbe {
    paths: Vec<PathBuf>,
}

impl DlProbe for SysDlProbe {
    fn open_candidate(&mut self, idx: usize) -> u64 {
        let Some(p) = self.paths.get(idx) else {
            return 0;
        };
        let Ok(name) = CString::new(p.as_os_str().as_encoded_bytes()) else {
            return 0;
        };
        let flags = if cfg!(target_os = "macos") { 2 | 4 } else { 2 };
        unsafe { dlopen(name.as_ptr(), flags) as usize as u64 }
    }
    fn has_opaque_pointers(&mut self, handle: u64) -> bool {
        unsafe {
            !dlsym(
                handle as usize as Handle,
                c"LLVMPointerTypeInContext".as_ptr(),
            )
            .is_null()
        }
    }
    fn close_handle(&mut self, handle: u64) {
        unsafe {
            dlclose(handle as usize as Handle);
        }
    }
}

fn library() -> io::Result<Handle> {
    let paths = candidate_paths();
    let n = paths.len();
    let mut probe = SysDlProbe { paths };
    probe_llvm_library(&mut probe, n)
        .map(|h| h as usize as Handle)
        .ok_or_else(|| io::Error::other("cannot load libLLVM 15 or newer"))
}

macro_rules! interface {
    ($($name:ident($($arg:ty),*) -> $ret:ty;)*) => {
        #[allow(non_snake_case)]
        struct Api { $($name: unsafe extern "C" fn($($arg),*) -> $ret,)* }
        impl Api {
            unsafe fn load() -> io::Result<Self> {
                let lib = library()?;
                let get = |name: &CStr| {
                    let p = unsafe { dlsym(lib, name.as_ptr()) };
                    if p.is_null() {
                        unsafe { dlclose(lib) };
                        return Err(io::Error::other(format!("missing {name:?}")));
                    }
                    Ok(p)
                };
                let api = Self { $($name: unsafe { std::mem::transmute::<Handle, unsafe extern "C" fn($($arg),*) -> $ret>(
                    get(CStr::from_bytes_with_nul(concat!(stringify!($name), "\0").as_bytes()).map_err(io::Error::other)?)?
                ) },)* };
                for arch in ["X86", "AArch64", "RISCV"] {
                    for suffix in ["TargetInfo", "Target", "TargetMC", "AsmPrinter"] {
                        let name = CString::new(format!("LLVMInitialize{arch}{suffix}")).map_err(io::Error::other)?;
                        if suffix == "TargetInfo" && unsafe { dlsym(lib, name.as_ptr()) }.is_null() {
                            break;
                        }
                        unsafe { std::mem::transmute::<Handle, unsafe extern "C" fn()>(get(&name)?)() };
                    }
                }
                Ok(api)
            }
        }
    };
}

interface! {
    LLVMContextCreate() -> Handle;
    LLVMContextDispose(Handle) -> ();
    LLVMCreateMemoryBufferWithMemoryRangeCopy(Str, usize, Str) -> Handle;
    LLVMParseIRInContext(Handle, Handle, *mut Handle, *mut Message) -> i32;
    LLVMDisposeModule(Handle) -> ();
    LLVMSetTarget(Handle, Str) -> ();
    LLVMGetTargetFromTriple(Str, *mut Handle, *mut Message) -> i32;
    LLVMCreateTargetMachine(Handle, Str, Str, Str, i32, i32, i32) -> Handle;
    LLVMDisposeTargetMachine(Handle) -> ();
    LLVMTargetMachineEmitToMemoryBuffer(Handle, Handle, i32, *mut Message, *mut Handle) -> i32;
    LLVMGetBufferStart(Handle) -> Str;
    LLVMGetBufferSize(Handle) -> usize;
    LLVMDisposeMemoryBuffer(Handle) -> ();
    LLVMDisposeMessage(Message) -> ();
}

fn triple_cstr(arch: ArchKind) -> &'static CStr {
    match arch {
        ArchKind::X86_64 => c"x86_64-linux-gnu",
        ArchKind::AArch64 => c"aarch64-linux-gnu",
        ArchKind::RiscV64 => c"riscv64-linux-gnu",
    }
}

struct SysLlvm<'a> {
    api: &'a Api,
    last_err: Option<String>,
}

impl<'a> SysLlvm<'a> {
    unsafe fn record_err(&mut self, msg: Message, fallback: &str) {
        if msg.is_null() {
            self.last_err = Some(fallback.to_owned());
        } else {
            let text = unsafe { CStr::from_ptr(msg) }
                .to_string_lossy()
                .into_owned();
            unsafe { (self.api.LLVMDisposeMessage)(msg) };
            self.last_err = Some(text);
        }
    }
}

impl LlvmBackend for SysLlvm<'_> {
    fn get_target(&mut self, arch: ArchKind) -> Option<u64> {
        let (mut target, mut msg) = (null_mut(), null_mut());
        let rc = unsafe {
            (self.api.LLVMGetTargetFromTriple)(triple_cstr(arch).as_ptr(), &mut target, &mut msg)
        };
        if rc != 0 {
            unsafe { self.record_err(msg, "target lookup failed") };
            return None;
        }
        Some(target as usize as u64)
    }
    fn create_ctx(&mut self) -> u64 {
        unsafe { (self.api.LLVMContextCreate)() as usize as u64 }
    }
    fn parse_ir(&mut self, ctx: u64, ir: &[u8]) -> Option<u64> {
        let (mut module, mut msg) = (null_mut(), null_mut());
        unsafe {
            let input = (self.api.LLVMCreateMemoryBufferWithMemoryRangeCopy)(
                ir.as_ptr().cast(),
                ir.len(),
                c"in.ll".as_ptr(),
            );
            if input.is_null() {
                self.last_err = Some("IR memory buffer allocation failed".to_owned());
                return None;
            }
            if (self.api.LLVMParseIRInContext)(ctx as usize as Handle, input, &mut module, &mut msg)
                != 0
            {
                self.record_err(msg, "IR parse failed");
                return None;
            }
        }
        Some(module as usize as u64)
    }
    fn set_target(&mut self, module: u64, arch: ArchKind) {
        unsafe { (self.api.LLVMSetTarget)(module as usize as Handle, triple_cstr(arch).as_ptr()) };
    }
    fn create_machine(
        &mut self,
        target: u64,
        arch: ArchKind,
        opt_level: i32,
        reloc_mode: i32,
        code_model: i32,
    ) -> u64 {
        let m = unsafe {
            (self.api.LLVMCreateTargetMachine)(
                target as usize as Handle,
                triple_cstr(arch).as_ptr(),
                c"".as_ptr(),
                c"".as_ptr(),
                opt_level,
                reloc_mode,
                code_model,
            )
        };
        if m.is_null() {
            self.last_err = Some("target machine unavailable".to_owned());
        }
        m as usize as u64
    }
    fn emit_obj(&mut self, machine: u64, module: u64) -> Option<Vec<u8>> {
        let (mut msg, mut obj) = (null_mut(), null_mut());
        unsafe {
            let status = (self.api.LLVMTargetMachineEmitToMemoryBuffer)(
                machine as usize as Handle,
                module as usize as Handle,
                1,
                &mut msg,
                &mut obj,
            );
            if status != 0 {
                self.record_err(msg, "object emission failed");
                return None;
            }
            let size = (self.api.LLVMGetBufferSize)(obj);
            let start = (self.api.LLVMGetBufferStart)(obj);
            let bytes = if size == 0 {
                Vec::new()
            } else if start.is_null() {
                (self.api.LLVMDisposeMemoryBuffer)(obj);
                self.last_err = Some("object buffer start was null".to_owned());
                return None;
            } else {
                std::slice::from_raw_parts(start.cast(), size).to_vec()
            };
            (self.api.LLVMDisposeMemoryBuffer)(obj);
            Some(bytes)
        }
    }
    fn dispose_machine(&mut self, machine: u64) {
        unsafe { (self.api.LLVMDisposeTargetMachine)(machine as usize as Handle) };
    }
    fn dispose_module(&mut self, module: u64) {
        unsafe { (self.api.LLVMDisposeModule)(module as usize as Handle) };
    }
    fn dispose_ctx(&mut self, ctx: u64) {
        unsafe { (self.api.LLVMContextDispose)(ctx as usize as Handle) };
    }
}

pub fn emit(ir: &[u8], arch: ArchKind) -> io::Result<Vec<u8>> {
    static API: OnceLock<io::Result<Api>> = OnceLock::new();
    let api = API
        .get_or_init(|| unsafe { Api::load() })
        .as_ref()
        .map_err(|e| io::Error::other(e.to_string()))?;
    let mut backend = SysLlvm {
        api,
        last_err: None,
    };
    emit_object_with(&mut backend, arch, ir).ok_or_else(|| {
        io::Error::other(
            backend
                .last_err
                .unwrap_or_else(|| "object emission failed".to_owned()),
        )
    })
}
