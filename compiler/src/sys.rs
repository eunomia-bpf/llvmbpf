use crate::decode_program;
use crate::ir_emit::{emit_ir_with, EmitConfig, IrHost};
use crate::object;
use crate::pipeline::{
    compile_plan, run_aot_pipeline, valid_c_compile_aot_arch, valid_c_emit_args, ArchKind,
    CompilerOs, ARCH_RISCV64_ID,
};
use std::ffi::{c_char, CStr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::{fs, io, process::Command, slice};

pub const ARCH_RISCV64: u16 = ARCH_RISCV64_ID;

/// Bindings for standalone IR and relocatable objects. Unnamed helpers use
/// _bpf_helper_ext_NNNN. The resolver returns the base for (src_reg, id);
/// the compiler adds the signed high word for map values (2 and 6).
#[derive(Default)]
pub struct Options<'a> {
    pub entry: Option<&'a str>,
    pub helper_name: Option<&'a dyn Fn(u32) -> Option<String>>,
    pub resolve_lddw: Option<extern "C" fn(u8, u32) -> u64>,
    pub context_only: bool,
    pub symbolic_constants: bool,
}

struct OptionsHost<'a> {
    options: Option<&'a Options<'a>>,
}

impl IrHost for OptionsHost<'_> {
    fn helper_name(&mut self, id: u32) -> Option<Vec<u8>> {
        self.options?.helper_name?(id).map(String::into_bytes)
    }
    fn resolve_lddw(&mut self, src: u8, id: u32) -> Option<u64> {
        let f = self.options?.resolve_lddw?;
        Some(f(src, id))
    }
}

fn make_cfg<'a>(options: Option<&'a Options<'a>>, object: bool) -> (&'a [u8], EmitConfig) {
    match options {
        Some(o) => (
            o.entry.unwrap_or("bpf_main").as_bytes(),
            EmitConfig {
                standalone: true,
                context_only: o.context_only,
                symbolic_constants: o.symbolic_constants,
                object,
            },
        ),
        None => (
            b"bpf_main",
            EmitConfig {
                standalone: false,
                context_only: false,
                symbolic_constants: false,
                object,
            },
        ),
    }
}

pub fn emit_llvm_ir(bytes: &[u8]) -> Option<String> {
    let m = decode_program(bytes)?;
    let mut host = OptionsHost { options: None };
    let (entry, cfg) = make_cfg(None, false);
    String::from_utf8(emit_ir_with(&mut host, m, bytes, entry, cfg)?).ok()
}

/// Emit target-independent IR with external helpers and symbolic pseudo addresses.
pub fn emit_llvm_ir_with_options(bytes: &[u8], options: &Options) -> Option<String> {
    let m = decode_program(bytes)?;
    let mut host = OptionsHost {
        options: Some(options),
    };
    let (entry, cfg) = make_cfg(Some(options), false);
    String::from_utf8(emit_ir_with(&mut host, m, bytes, entry, cfg)?).ok()
}

struct SysCompilerOs {
    dir: PathBuf,
    last_err: Option<io::Error>,
}

impl SysCompilerOs {
    fn run(&mut self, cmd: &str, args: &str) -> Option<Vec<u8>> {
        let o = match Command::new(cmd)
            .current_dir(&self.dir)
            .args(args.split_ascii_whitespace())
            .env("LC_ALL", "C")
            .output()
        {
            Ok(o) => o,
            Err(e) => {
                self.last_err = Some(e);
                return None;
            }
        };
        if !o.status.success() {
            let error = String::from_utf8_lossy(&o.stderr).into_owned();
            self.last_err = Some(io::Error::other(error));
            return None;
        }
        Some(o.stdout)
    }
}

impl CompilerOs for SysCompilerOs {
    fn write_ir(&mut self, ir: &[u8]) -> bool {
        if let Err(e) = fs::write(self.dir.join("in.ll"), ir) {
            self.last_err = Some(e);
            return false;
        }
        true
    }
    fn run_llc(&mut self, arch: ArchKind) -> bool {
        let triple = match arch {
            ArchKind::X86_64 => "x86_64-linux-gnu",
            ArchKind::AArch64 => "aarch64-linux-gnu",
            ArchKind::RiscV64 => "riscv64-linux-gnu",
        };
        let args =
            format!("-O3 -mtriple={triple} -relocation-model=pic -filetype=obj in.ll -o in.o");
        self.run("llc", &args).is_some()
    }
    fn write_linker_script(&mut self) -> bool {
        let script = "SECTIONS { . = 0; .text : { *(.text.bpf_main) *(.text*) *(.rodata*) } /DISCARD/ : { *(.eh_frame*) *(.note*) *(.comment*) } } ASSERT(bpf_main == 0, \"entry offset\")";
        if let Err(e) = fs::write(self.dir.join("link.ld"), script) {
            self.last_err = Some(e);
            return false;
        }
        true
    }
    fn run_lld(&mut self) -> bool {
        self.run(
            "ld.lld",
            "-static --no-undefined -e bpf_main -T link.ld in.o -o out",
        )
        .is_some()
    }
    fn check_no_relocs(&mut self) -> bool {
        let Some(rel) = self.run("llvm-readelf", "-r out") else {
            return false;
        };
        if String::from_utf8_lossy(&rel).trim() != "There are no relocations in this file." {
            self.last_err = Some(io::Error::other("relocations"));
            return false;
        }
        true
    }
    fn run_objcopy(&mut self) -> bool {
        self.run("llvm-objcopy", "-O binary -j .text out code")
            .is_some()
    }
    fn read_code(&mut self) -> Option<Vec<u8>> {
        match fs::read(self.dir.join("code")) {
            Ok(c) => Some(c),
            Err(e) => {
                self.last_err = Some(e);
                None
            }
        }
    }
    fn cleanup_dir(&mut self) -> bool {
        if let Err(e) = fs::remove_dir_all(&self.dir) {
            if self.last_err.is_none() {
                self.last_err = Some(e);
            }
            return false;
        }
        true
    }
}

/// Emit relocatable ELF. Unresolved map fds are handles and map values call
/// __lddw_helper_map_val. Other unresolved pseudo addresses remain external.
pub fn compile_aot_object(bytes: &[u8], arch: u16, options: &Options) -> io::Result<Vec<u8>> {
    compile(bytes, arch, Some(options))
}

pub fn compile_aot(bytes: &[u8], arch: u16) -> io::Result<Vec<u8>> {
    compile(bytes, arch, None)
}

fn compile(bytes: &[u8], arch: u16, options: Option<&Options>) -> io::Result<Vec<u8>> {
    let mut host = OptionsHost { options };
    let (entry, cfg) = make_cfg(options, true);
    let (arch_kind, helpers, slots, ir) = compile_plan(&mut host, bytes, entry, arch, cfg)
        .ok_or_else(|| io::Error::other("invalid bytecode, arch, or symbol"))?;
    if options.is_some() {
        return object::emit(&ir, arch_kind);
    }
    static ID: AtomicU64 = AtomicU64::new(0);
    let id = ID.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("vbpf-{}-{id}", std::process::id()));
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().mode(0o700).create(&dir)?;
    let mut os = SysCompilerOs {
        dir,
        last_err: None,
    };
    run_aot_pipeline(&mut os, arch, arch_kind, helpers, slots, &ir).ok_or_else(|| {
        os.last_err
            .unwrap_or_else(|| io::Error::other("compile failed"))
    })
}

#[repr(C)]
pub struct Buffer {
    pub data: *mut u8,
    pub len: usize,
}

#[repr(C)]
pub struct COptions {
    entry: *const c_char,
    helper_name: Option<extern "C" fn(u32) -> *const c_char>,
    resolve_lddw: Option<extern "C" fn(u8, u32) -> u64>,
    context_only: bool,
    symbolic_constants: bool,
}

/// # Safety
/// Input spans len bytes, out is fresh storage, and options and any returned
/// C strings must remain valid for the call. Select IR with arch zero.
#[no_mangle]
pub unsafe extern "C" fn llvmbpf_emit_with_options(
    p: *const u8,
    len: usize,
    arch: u16,
    options: *const COptions,
    out: *mut Buffer,
) -> i32 {
    if !valid_c_emit_args(!p.is_null(), !out.is_null(), len) {
        return -1;
    }
    let b = unsafe { slice::from_raw_parts(p, len) };
    let text = |p: *const c_char| {
        (!p.is_null()).then(|| unsafe { CStr::from_ptr(p) }.to_str().unwrap_or_default())
    };
    let opts = unsafe { options.as_ref() };
    let name = |id| text(opts?.helper_name?(id)).map(str::to_owned);
    let bindings = opts.map(|o| Options {
        entry: text(o.entry),
        helper_name: Some(&name),
        resolve_lddw: o.resolve_lddw,
        context_only: o.context_only,
        symbolic_constants: o.symbolic_constants,
    });
    let result = if arch == 0 {
        let mut host = OptionsHost {
            options: bindings.as_ref(),
        };
        let (entry, cfg) = make_cfg(bindings.as_ref(), false);
        decode_program(b).and_then(|m| emit_ir_with(&mut host, m, b, entry, cfg))
    } else {
        compile(b, arch, bindings.as_ref()).ok()
    };
    let Some(data) = result else {
        return -1;
    };
    unsafe {
        out.write(Buffer {
            len: data.len(),
            data: Box::into_raw(data.into_boxed_slice()).cast(),
        });
    }
    0
}

/// # Safety
/// Input spans len bytes and out points to fresh buffer storage.
#[no_mangle]
pub unsafe extern "C" fn llvmbpf_compile_aot(
    p: *const u8,
    len: usize,
    arch: u16,
    out: *mut Buffer,
) -> i32 {
    if !valid_c_compile_aot_arch(arch) {
        return -1;
    }
    unsafe { llvmbpf_emit_with_options(p, len, arch, std::ptr::null(), out) }
}

/// # Safety
/// Input spans len bytes and out points to fresh buffer storage.
#[no_mangle]
pub unsafe extern "C" fn llvmbpf_emit_llvm_ir(p: *const u8, len: usize, out: *mut Buffer) -> i32 {
    unsafe { llvmbpf_emit_with_options(p, len, 0, std::ptr::null(), out) }
}

/// # Safety
/// Pass an unmodified successful output exactly once.
#[no_mangle]
pub unsafe extern "C" fn llvmbpf_compiler_free(b: Buffer) {
    if !b.data.is_null() {
        drop(unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(b.data, b.len)) });
    }
}
