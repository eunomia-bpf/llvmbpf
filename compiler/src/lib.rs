use llvmbpf_compiler_core::{
    decode_program, lower_insn, Arg, Bin, Bpf, IrOp, IrOp::*, IrPlan, Module, Pred, Rmw, V,
};
use std::collections::BTreeSet;
use std::ffi::{c_char, CStr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::{fmt::Write, fs, io, process::Command, slice};

macro_rules! name {
    ($v:expr, $t:ident, $($x:ident),+) => {
        match $v { $($t::$x => stringify!($x)),+ }.to_ascii_lowercase()
    };
}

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

fn symbol(name: &str) -> Option<&str> {
    (name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !name.starts_with("__llvmbpf_pseudo_")
        && name != "__lddw_helper_map_val")
        .then_some(name)
}

fn print_ir(m: Module, bytes: &[u8], options: Option<&Options>, object: bool) -> Option<String> {
    let mut declarations = BTreeSet::new();
    let mut s = String::from(
        r#"
%env = type { ptr, i32, i32, ptr }
declare void @llvm.memset.inline.p0.i64(ptr, i8, i64 immarg, i1 immarg)
declare i16 @llvm.bswap.i16(i16)
declare i32 @llvm.bswap.i32(i32)
declare i64 @llvm.bswap.i64(i64)
"#,
    );
    let entry = symbol(options.and_then(|o| o.entry).unwrap_or("bpf_main"))?;
    if let Some(o) = options {
        let len = if o.context_only { "" } else { ", i64 %a2" };
        writeln!(s, "define i64 @{entry}(ptr %mem{len}) {{").unwrap();
        s.push_str("%a1 = ptrtoint ptr %mem to i64\n");
        for i in if o.context_only { 2 } else { 3 }..=9 {
            writeln!(s, "%a{i} = add i64 0, 0").unwrap();
        }
        s.push_str("%pc = add i32 0, 0\n");
    } else {
        s.push_str(r#"define i64 @bpf_main(ptr %mem, i64 %len, ptr %e) section ".text.bpf_main" {
 %base = ptrtoint ptr %mem to i64
 %ret = call i64 @run(ptr %e, i32 0, i64 %base, i64 %len, i64 0, i64 0, i64 0, i64 0, i64 0, i64 0, i64 0)
 ret i64 %ret
}
define internal i64 @run(ptr %e, i32 %pc, i64 %a1, i64 %a2, i64 %a3, i64 %a4, i64 %a5, i64 %a6, i64 %a7, i64 %a8, i64 %a9) {
"#);
    }
    s.push_str(
        r#" %stack = alloca [512 x i8], align 16
 call void @llvm.memset.inline.p0.i64(ptr %stack, i8 0, i64 512, i1 false)
 %top = getelementptr i8, ptr %stack, i64 512
 %a10 = ptrtoint ptr %top to i64
 %a0 = add i64 0, 0
"#,
    );
    for i in 0..=10 {
        writeln!(s, "%r{i} = alloca i64\nstore i64 %a{i}, ptr %r{i}").unwrap();
    }
    s.push_str("switch i32 %pc, label %b0 [\n");
    let mut labels = BTreeSet::new();
    for (_, plan) in &m.ops {
        if let Bpf::Local(p) = plan {
            if labels.insert(p) {
                writeln!(s, "i32 {p}, label %b{p}").unwrap();
            }
        }
    }
    s.push_str("]\nfail:\nret i64 0\n");
    for (pc, i) in m.ops {
        writeln!(s, "b{pc}:").unwrap();
        let mut args = String::new();
        let mut callee = String::new();
        match (options, &i) {
            (Some(_), Bpf::Local(_)) => return None,
            (Some(o), Bpf::Helper(id)) => {
                let custom = o.helper_name.and_then(|f| f(*id));
                let name = custom.unwrap_or_else(|| format!("_bpf_helper_ext_{id:04}"));
                if symbol(&name)? == entry {
                    return None;
                }
                declarations.insert(format!("declare i64 @{name}(i64, i64, i64, i64, i64)"));
                callee = format!("@{name}");
            }
            (None, Bpf::Helper(_)) => callee = format!("%v{pc}_x"),
            (Some(o), Bpf::Slot(dst, _) | Bpf::Immediate(dst, _))
                if matches!(i, Bpf::Slot(..)) || o.symbolic_constants =>
            {
                let b = &bytes[pc * 8..];
                let src = b[1] >> 4;
                let id = u32::from_le_bytes(b[4..8].try_into().ok()?);
                let off = i32::from_le_bytes(b[12..16].try_into().ok()?);
                let value = if let Some(resolve) = o.resolve_lddw.filter(|_| src != 0) {
                    let base = resolve(src, id);
                    base.wrapping_add_signed(if matches!(src, 2 | 6) { off as i64 } else { 0 })
                        .to_string()
                } else if object && src == 1 {
                    id.to_string()
                } else if object && src == 2 {
                    declarations.insert("declare i64 @__lddw_helper_map_val(i64)".into());
                    writeln!(s, "%map{pc} = call i64 @__lddw_helper_map_val(i64 {id})\n%val{pc} = add i64 %map{pc}, {off}").unwrap();
                    format!("%val{pc}")
                } else {
                    let kind = match src {
                        0 => format!("const64_{off:08x}{id:08x}"),
                        1 => format!("map_fd_{id:08x}"),
                        2 => format!("map_value_fd_{id:08x}_off_{off:08x}"),
                        3 => format!("var_addr_{id:08x}"),
                        4 => format!("code_addr_{id:08x}"),
                        5 => format!("map_idx_{id:08x}"),
                        6 => format!("map_value_idx_{id:08x}_off_{off:08x}"),
                        _ => return None,
                    };
                    let global = format!("@__llvmbpf_pseudo_{kind}");
                    declarations.insert(format!("{global} = external global i8"));
                    format!("ptrtoint (ptr {global} to i64)")
                };
                writeln!(s, "store i64 {value}, ptr %r{dst}\nbr label %b{}", pc + 2).unwrap();
                continue;
            }
            _ => {}
        }
        let v = |x: &V| match x {
            V::Zero => "0".into(),
            V::One => "1".into(),
            V::Minus => "-1".into(),
            V::Min32 => i32::MIN.to_string(),
            V::Min64 => i64::MIN.to_string(),
            V::Mask32 => "31".into(),
            V::Mask64 => "63".into(),
            _ => format!(
                "%v{pc}_{}",
                name!(
                    x, V, X, Y, R, A, B, C, D, E, F, G, H, Q, Z, Zero, One, Minus, Min32, Min64,
                    Mask32, Mask64
                )
            ),
        };
        let mut print = |ops: &[IrOp]| {
            for ir in ops {
                let line = match ir {
                    Skip => continue,
                    Constant(x) => format!("%v{pc}_a = add i64 0, {x}"),
                    Read(t, Arg::Reg(r)) => format!("{} = load i64, ptr %r{r}", v(t)),
                    Read(t, Arg::Imm(i)) => format!("{} = add i64 0, {i}", v(t)),
                    Write(r, a) => format!("store i64 {}, ptr %r{r}", v(a)),
                    Binary(t, op, w, a, b) => {
                        let op = name!(
                            op, Bin, Add, Sub, Mul, And, Or, Xor, Shl, Lshr, Ashr, Udiv, Urem,
                            Sdiv, Srem
                        );
                        format!("{} = {op} i{w} {}, {}", v(t), v(a), v(b))
                    }
                    Compare(t, p, w, a, b) => {
                        let op =
                            name!(p, Pred, Eq, Ne, Ugt, Uge, Ult, Ule, Sgt, Sge, Slt, Sle, Set);
                        format!("{} = icmp {op} i{w} {}, {}", v(t), v(a), v(b))
                    }
                    Select(t, w, c, a, b) => format!(
                        "{} = select i1 {}, i{w} {}, i{w} {}",
                        v(t),
                        v(c),
                        v(a),
                        v(b)
                    ),
                    Trunc(t, w, a, n) => format!("{} = trunc i{w} {} to i{n}", v(t), v(a)),
                    Extend(t, sign, w, a, n) => format!(
                        "{} = {} i{w} {} to i{n}",
                        v(t),
                        if *sign { "sext" } else { "zext" },
                        v(a)
                    ),
                    Swap(w, a) => format!("%v{pc}_q = call i{w} @llvm.bswap.i{w}(i{w} {})", v(a)),
                    Offset(k) => format!("%addr{pc} = add i64 %v{pc}_x, {k}"),
                    Pointer => format!("%p{pc} = inttoptr i64 %addr{pc} to ptr"),
                    LoadMem(w) => format!("%v{pc}_q = load i{w}, ptr %p{pc}, align 1"),
                    StoreMem(w, a) => format!("store i{w} {}, ptr %p{pc}, align 1", v(a)),
                    AlignedMask(w) => format!("%v{pc}_e = and i64 %addr{pc}, {}", w / 8 - 1),
                    Guard(a, i) => format!("br i1 {}, label %ok{pc}_{i}, label %fail", v(a)),
                    Label(i) => format!("ok{pc}_{i}:"),
                    AtomicRmw(op, w, a) => {
                        let op = name!(op, Rmw, Add, Or, And, Xor, Xchg, Cmp);
                        format!(
                            "%v{pc}_q = atomicrmw {op} ptr %p{pc}, i{w} {} seq_cst",
                            v(a)
                        )
                    }
                    CmpXchg(w, a, c) => format!(
                        "%pair{pc} = cmpxchg ptr %p{pc}, i{w} {}, i{w} {} seq_cst seq_cst",
                        v(c),
                        v(a)
                    ),
                    Extract(w) => format!("%v{pc}_q = extractvalue {{i{w}, i1}} %pair{pc}, 0"),
                    EnvPresent => format!("%v{pc}_a = icmp ne ptr %e, null"),
                    Field(t, i) => format!("{} = getelementptr %env, ptr %e, i32 0, i32 {i}", v(t)),
                    Count => format!("%v{pc}_c = load i32, ptr %v{pc}_b"),
                    Table => format!("%v{pc}_e = load ptr, ptr %v{pc}_d"),
                    Bound(k) => format!("%v{pc}_f = icmp ugt i32 %v{pc}_c, {k}"),
                    Present(t, a) => format!("{} = icmp ne ptr {}, null", v(t), v(a)),
                    Element(k) => format!("%slot{pc} = getelementptr i64, ptr %v{pc}_e, i64 {k}"),
                    Lookup(true) => format!("%v{pc}_x = load ptr, ptr %slot{pc}"),
                    Lookup(false) => format!("%v{pc}_q = load i64, ptr %slot{pc}"),
                    Argument(r) => {
                        if !args.is_empty() {
                            args.push_str(", ");
                        }
                        write!(args, "i64 %arg{pc}_{r}").unwrap();
                        format!("%arg{pc}_{r} = load i64, ptr %r{r}")
                    }
                    Invoke => format!("%v{pc}_q = call i64 {callee}({args})"),
                    Call(t) => format!("%v{pc}_q = call i64 @run(ptr %e, i32 {t}, {args})"),
                    Return(a) => format!("ret i64 {}", v(a)),
                    JumpTo(t) => format!("br label %b{t}"),
                    Next(n) => format!("br label %b{}", pc + *n as usize),
                    BranchIf(a, t) => format!("br i1 {}, label %b{t}, label %b{}", v(a), pc + 1),
                };
                writeln!(s, "{line}").unwrap();
            }
        };
        match &lower_insn(i) {
            IrPlan::Short(a) => print(a),
            IrPlan::Block(a) => print(a),
            IrPlan::Calc(a, b, c) => {
                print(a);
                print(b);
                print(c);
            }
            IrPlan::Lookup(_, tail) if options.is_some() => {
                print(&tail[tail.iter().position(|op| matches!(op, Argument(1)))?..])
            }
            IrPlan::Lookup(a, b) => {
                print(a);
                print(b);
            }
        }
    }
    s.push_str("}\n");
    for decl in declarations {
        writeln!(s, "{decl}").unwrap();
    }
    Some(s)
}

pub fn emit_llvm_ir(bytes: &[u8]) -> Option<String> {
    print_ir(decode_program(bytes)?, bytes, None, false)
}

/// Emit target-independent IR with external helpers and symbolic pseudo addresses.
pub fn emit_llvm_ir_with_options(bytes: &[u8], options: &Options) -> Option<String> {
    print_ir(decode_program(bytes)?, bytes, Some(options), false)
}

pub const ARCH_RISCV64: u16 = 3;
/// Emit relocatable ELF. Unresolved map fds are handles and map values call
/// __lddw_helper_map_val. Other unresolved pseudo addresses remain external.
pub fn compile_aot_object(bytes: &[u8], arch: u16, options: &Options) -> io::Result<Vec<u8>> {
    compile(bytes, arch, Some(options))
}
pub fn compile_aot(bytes: &[u8], arch: u16) -> io::Result<Vec<u8>> {
    compile(bytes, arch, None)
}
fn compile(bytes: &[u8], arch: u16, options: Option<&Options>) -> io::Result<Vec<u8>> {
    let triple = match arch {
        1 => "-mtriple=x86_64-linux-gnu",
        2 => "-mtriple=aarch64-linux-gnu",
        ARCH_RISCV64 if options.is_some() => "-mtriple=riscv64-linux-gnu",
        _ => return Err(io::Error::other("bad arch")),
    };
    let m = decode_program(bytes).ok_or_else(|| io::Error::other("invalid bytecode"))?;
    static ID: AtomicU64 = AtomicU64::new(0);
    let id = ID.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("vbpf-{}-{id}", std::process::id()));
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().mode(0o700).create(&dir)?;
    let run = |cmd: &str, args: &str| -> io::Result<Vec<u8>> {
        let o = Command::new(cmd)
            .current_dir(&dir)
            .args(args.split_ascii_whitespace())
            .env("LC_ALL", "C")
            .output()?;
        if !o.status.success() {
            let error = String::from_utf8_lossy(&o.stderr);
            return Err(io::Error::other(error.into_owned()));
        }
        Ok(o.stdout)
    };
    let result = (|| {
        let (helpers, slots) = (m.helpers, m.slots.len() as u32);
        let ir = print_ir(m, bytes, options, true)
            .ok_or_else(|| io::Error::other("invalid standalone program or symbol"))?;
        fs::write(dir.join("in.ll"), ir)?;
        let flags = match (options, arch) {
            (None, _) => "-relocation-model=pic",
            (Some(_), 1) => "-relocation-model=static -code-model=large",
            _ => "-relocation-model=static",
        };
        let args = format!("-O3 {triple} {flags} -filetype=obj in.ll -o in.o");
        run("llc", &args)?;
        if options.is_some() {
            return fs::read(dir.join("in.o"));
        }
        fs::write(dir.join("link.ld"),"SECTIONS { . = 0; .text : { *(.text.bpf_main) *(.text*) *(.rodata*) } /DISCARD/ : { *(.eh_frame*) *(.note*) *(.comment*) } } ASSERT(bpf_main == 0, \"entry offset\")")?;
        let link = "-static --no-undefined -e bpf_main -T link.ld in.o -o out";
        run("ld.lld", link)?;
        let rel = run("llvm-readelf", "-r out")?;
        if String::from_utf8_lossy(&rel).trim() != "There are no relocations in this file." {
            return Err(io::Error::other("relocations"));
        }
        run("llvm-objcopy", "-O binary -j .text out code")?;
        let code = fs::read(dir.join("code"))?;
        let mut image = b"VBPF\x01\0".to_vec();
        image.extend(arch.to_le_bytes());
        let size = u32::try_from(code.len()).map_err(io::Error::other)?;
        for x in [0, size, helpers, slots, 0, 0] {
            image.extend(x.to_le_bytes());
        }
        image.extend(code);
        Ok(image)
    })();
    fs::remove_dir_all(dir)?;
    result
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
    if p.is_null() || out.is_null() || len > 8_000_000 {
        return -1;
    }
    let b = slice::from_raw_parts(p, len);
    let text =
        |p: *const c_char| (!p.is_null()).then(|| CStr::from_ptr(p).to_str().unwrap_or_default());
    let opts = options.as_ref();
    let name = |id| text(opts?.helper_name?(id)).map(str::to_owned);
    let bindings = opts.map(|o| Options {
        entry: text(o.entry),
        helper_name: Some(&name),
        resolve_lddw: o.resolve_lddw,
        context_only: o.context_only,
        symbolic_constants: o.symbolic_constants,
    });
    let result = if arch == 0 {
        decode_program(b)
            .and_then(|m| print_ir(m, b, bindings.as_ref(), false))
            .map(String::into_bytes)
    } else {
        compile(b, arch, bindings.as_ref()).ok()
    };
    let Some(data) = result else {
        return -1;
    };
    out.write(Buffer {
        len: data.len(),
        data: Box::into_raw(data.into_boxed_slice()).cast(),
    });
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
    if arch == 0 {
        return -1;
    }
    llvmbpf_emit_with_options(p, len, arch, std::ptr::null(), out)
}
/// # Safety
/// Input spans len bytes and out points to fresh buffer storage.
#[no_mangle]
pub unsafe extern "C" fn llvmbpf_emit_llvm_ir(p: *const u8, len: usize, out: *mut Buffer) -> i32 {
    llvmbpf_emit_with_options(p, len, 0, std::ptr::null(), out)
}
/// # Safety
/// Pass an unmodified successful output exactly once.
#[no_mangle]
pub unsafe extern "C" fn llvmbpf_compiler_free(b: Buffer) {
    if !b.data.is_null() {
        drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(
            b.data, b.len,
        )));
    }
}
