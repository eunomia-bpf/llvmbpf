use llvmbpf_compiler_core::{
    decode_program, lower_insn, Arg, Bin, Bpf, IrOp, IrOp::*, IrPlan, Module, Pred, Rmw, V,
};
use std::sync::atomic::{AtomicU64, Ordering};
use std::{fmt::Write, fs, io, process::Command, slice};

macro_rules! name {
    ($v:expr, $t:ident, $($x:ident),+) => {
        match $v { $($t::$x => stringify!($x)),+ }.to_ascii_lowercase()
    };
}

fn print_ir(m: Module) -> String {
    let mut s = String::from(
        r#"
%env = type { ptr, i32, i32, ptr }
declare void @llvm.memset.inline.p0.i64(ptr, i8, i64 immarg, i1 immarg)
declare i16 @llvm.bswap.i16(i16)
declare i32 @llvm.bswap.i32(i32)
declare i64 @llvm.bswap.i64(i64)
define i64 @bpf_main(ptr %mem, i64 %len, ptr %e) section ".text.bpf_main" {
 %base = ptrtoint ptr %mem to i64
 %ret = call i64 @run(ptr %e, i32 0, i64 %base, i64 %len, i64 0, i64 0, i64 0, i64 0, i64 0, i64 0, i64 0)
 ret i64 %ret
}
define internal i64 @run(ptr %e, i32 %pc, i64 %a1, i64 %a2, i64 %a3, i64 %a4, i64 %a5, i64 %a6, i64 %a7, i64 %a8, i64 %a9) {
 %stack = alloca [512 x i8], align 16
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
    let mut labels = std::collections::BTreeSet::new();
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
                    Invoke => format!("%v{pc}_q = call i64 %v{pc}_x({args})"),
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
            IrPlan::Lookup(a, b) => {
                print(a);
                print(b);
            }
        }
    }
    s.push_str("}\n");
    s
}

pub fn emit_llvm_ir(bytes: &[u8]) -> Option<String> {
    decode_program(bytes).map(print_ir)
}

/// Direct native compilation with no external tools.
pub fn compile_native(bytes: &[u8], arch: u16) -> Option<Vec<u8>> {
    match arch {
        1 => llvmbpf_compiler_core::compile_native_x86_64(bytes),
        2 => llvmbpf_compiler_core::compile_native_aarch64(bytes),
        _ => None,
    }
}

pub fn compile_aot(bytes: &[u8], arch: u16) -> io::Result<Vec<u8>> {
    let triple = match arch {
        1 => "-mtriple=x86_64-linux-gnu",
        2 => "-mtriple=aarch64-linux-gnu",
        _ => return Err(io::Error::other("bad arch")),
    };
    let m = decode_program(bytes).ok_or_else(|| io::Error::other("invalid bytecode"))?;
    static ID: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "vbpf-{}-{}",
        std::process::id(),
        ID.fetch_add(1, Ordering::Relaxed)
    ));
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().mode(0o700).create(&dir)?;
    let run = |cmd: &str, args: &[&str]| -> io::Result<Vec<u8>> {
        let o = Command::new(cmd)
            .current_dir(&dir)
            .args(args)
            .env("LC_ALL", "C")
            .output()?;
        if !o.status.success() {
            return Err(io::Error::other(
                String::from_utf8_lossy(&o.stderr).into_owned(),
            ));
        }
        Ok(o.stdout)
    };
    let result = (|| {
        let (helpers, slots) = (m.helpers, m.slots.len() as u32);
        fs::write(dir.join("in.ll"), print_ir(m))?;
        fs::write(dir.join("link.ld"),"SECTIONS { . = 0; .text : { *(.text.bpf_main) *(.text*) *(.rodata*) } /DISCARD/ : { *(.eh_frame*) *(.note*) *(.comment*) } } ASSERT(bpf_main == 0, \"entry offset\")")?;
        run(
            "llc",
            &[
                "-O3",
                triple,
                "-relocation-model=pic",
                "-filetype=obj",
                "in.ll",
                "-o",
                "in.o",
            ],
        )?;
        run(
            "ld.lld",
            &[
                "-static",
                "--no-undefined",
                "-e",
                "bpf_main",
                "-T",
                "link.ld",
                "in.o",
                "-o",
                "out",
            ],
        )?;
        let rel = run("llvm-readelf", &["-r", "out"])?;
        if String::from_utf8_lossy(&rel).trim() != "There are no relocations in this file." {
            return Err(io::Error::other("relocations"));
        }
        run(
            "llvm-objcopy",
            &["-O", "binary", "-j", ".text", "out", "code"],
        )?;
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

unsafe fn export(p: *const u8, len: usize, arch: u16, native: bool, out: *mut Buffer) -> i32 {
    if p.is_null() || out.is_null() || len > 8_000_000 {
        return -1;
    }
    let b = slice::from_raw_parts(p, len);
    let result = if native {
        compile_native(b, arch)
    } else if arch == 0 {
        emit_llvm_ir(b).map(String::into_bytes)
    } else {
        compile_aot(b, arch).ok()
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
pub unsafe extern "C" fn llvmbpf_compile_native(
    p: *const u8,
    len: usize,
    arch: u16,
    out: *mut Buffer,
) -> i32 {
    export(p, len, arch, true, out)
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
    export(p, len, arch, false, out)
}
/// # Safety
/// Input spans len bytes and out points to fresh buffer storage.
#[no_mangle]
pub unsafe extern "C" fn llvmbpf_emit_llvm_ir(p: *const u8, len: usize, out: *mut Buffer) -> i32 {
    export(p, len, 0, false, out)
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
