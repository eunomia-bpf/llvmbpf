//! Relocatable objects are compiled inside the caller. Spawning a child here
//! would deliver SIGCHLD to applications that use it to end tracing.
use std::ffi::{c_char, c_void, CStr, CString};
use std::io;
use std::path::Path;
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

fn open(path: impl AsRef<Path>) -> Option<Handle> {
    let name = CString::new(path.as_ref().as_os_str().as_encoded_bytes()).ok()?;
    // RTLD_NOW | RTLD_LOCAL
    let flags = if cfg!(target_os = "macos") { 2 | 4 } else { 2 };
    unsafe {
        let lib = dlopen(name.as_ptr(), flags);
        if lib.is_null() {
            return None;
        }
        // Opaque pointers require LLVM 15 or newer.
        if dlsym(lib, c"LLVMPointerTypeInContext".as_ptr()).is_null() {
            dlclose(lib);
            return None;
        }
        Some(lib)
    }
}

const NAMES: &[&str] = &[
    #[cfg(target_os = "macos")]
    "libLLVM.dylib",
    "libLLVM.so",
];

fn adjacent(exe: &Path) -> Option<Handle> {
    if !exe.is_file() {
        return None;
    }
    let exe = exe.canonicalize().ok()?;
    let dir = exe.parent()?.parent()?.join("lib");
    if let Some(lib) = NAMES.iter().find_map(|name| open(dir.join(name))) {
        return Some(lib);
    }
    for entry in std::fs::read_dir(dir).ok()?.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with("libLLVM-") && name.contains(".so") {
            if let Some(lib) = open(entry.path()) {
                return Some(lib);
            }
        }
    }
    None
}

fn library() -> io::Result<Handle> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    let find = |exe: &Path| std::env::split_paths(&path).find_map(|dir| adjacent(&dir.join(exe)));
    let config = std::env::var_os("LLVM_CONFIG");
    let versions = || (15..=20).rev();
    find(Path::new("llc"))
        .or_else(|| config.as_deref().and_then(|exe| find(Path::new(exe))))
        .or_else(|| NAMES.iter().find_map(open))
        .or_else(|| versions().find_map(|v| open(format!("libLLVM-{v}.so.1"))))
        .or_else(|| open("libLLVM.so.1"))
        .or_else(|| versions().find_map(|v| open(format!("/usr/lib/llvm-{v}/lib/libLLVM.so"))))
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
                    let p = dlsym(lib, name.as_ptr());
                    if p.is_null() {
                        dlclose(lib);
                        return Err(io::Error::other(format!("missing {name:?}")));
                    }
                    Ok(p)
                };
                let api = Self { $($name: std::mem::transmute::<Handle, unsafe extern "C" fn($($arg),*) -> $ret>(
                    get(CStr::from_bytes_with_nul(concat!(stringify!($name), "\0").as_bytes()).map_err(io::Error::other)?)?
                ),)* };
                for arch in ["X86", "AArch64", "RISCV"] {
                    for suffix in ["TargetInfo", "Target", "TargetMC", "AsmPrinter"] {
                        let name = CString::new(format!("LLVMInitialize{arch}{suffix}")).map_err(io::Error::other)?;
                        if suffix == "TargetInfo" && dlsym(lib, name.as_ptr()).is_null() {
                            break;
                        }
                        std::mem::transmute::<Handle, unsafe extern "C" fn()>(get(&name)?)();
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

pub fn emit(ir: &str, triple: &CStr, large: bool) -> io::Result<Vec<u8>> {
    static API: OnceLock<io::Result<Api>> = OnceLock::new();
    let api = API
        .get_or_init(|| unsafe { Api::load() })
        .as_ref()
        .map_err(|e| io::Error::other(e.to_string()))?;
    unsafe {
        let error = |msg: Message| {
            if msg.is_null() {
                return io::Error::other("object emission failed");
            }
            let text = CStr::from_ptr(msg).to_string_lossy().into_owned();
            (api.LLVMDisposeMessage)(msg);
            io::Error::other(text)
        };
        let (mut target, mut module, mut msg, mut obj) =
            (null_mut(), null_mut(), null_mut(), null_mut());
        if (api.LLVMGetTargetFromTriple)(triple.as_ptr(), &mut target, &mut msg) != 0 {
            return Err(error(msg));
        }
        let ctx = (api.LLVMContextCreate)();
        // Parsing takes ownership of the input buffer even on failure.
        let input = (api.LLVMCreateMemoryBufferWithMemoryRangeCopy)(
            ir.as_ptr().cast(),
            ir.len(),
            c"in.ll".as_ptr(),
        );
        if (api.LLVMParseIRInContext)(ctx, input, &mut module, &mut msg) != 0 {
            (api.LLVMContextDispose)(ctx);
            return Err(error(msg));
        }
        (api.LLVMSetTarget)(module, triple.as_ptr());
        // Aggressive optimization, static relocations, large addressing on x86-64.
        let machine = (api.LLVMCreateTargetMachine)(
            target,
            triple.as_ptr(),
            c"".as_ptr(),
            c"".as_ptr(),
            3,
            1,
            if large { 6 } else { 0 },
        );
        let result = if machine.is_null() {
            Err(io::Error::other("target machine unavailable"))
        } else {
            let status =
                (api.LLVMTargetMachineEmitToMemoryBuffer)(machine, module, 1, &mut msg, &mut obj);
            (api.LLVMDisposeTargetMachine)(machine);
            if status != 0 {
                Err(error(msg))
            } else {
                let bytes = std::slice::from_raw_parts(
                    (api.LLVMGetBufferStart)(obj).cast(),
                    (api.LLVMGetBufferSize)(obj),
                )
                .to_vec();
                (api.LLVMDisposeMemoryBuffer)(obj);
                Ok(bytes)
            }
        };
        (api.LLVMDisposeModule)(module);
        (api.LLVMContextDispose)(ctx);
        result
    }
}
