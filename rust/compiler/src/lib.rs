use llvmbpf_compiler_core::{emit_llvm_ir as lower, Ir::*, Module};
use std::sync::atomic::{AtomicU64, Ordering};
use std::{fmt::Write, fs, io, process::Command, slice};

fn render(m: &Module) -> String {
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
    for op in &m.ops {
        if let Local(p) = op {
            if labels.insert(p) {
                writeln!(s, "i32 {p}, label %b{p}").unwrap();
            }
        }
    }
    s.push_str("]\nfail:\nret i64 0\n");
    for (n, ir) in m.ops.iter().enumerate() {
        let args = |s: &mut String, count: u8| {
            let mut a = String::new();
            for j in 1..=count {
                writeln!(s, "%arg{n}_{j} = load i64, ptr %r{j}").unwrap();
                write!(a, ", i64 %arg{n}_{j}").unwrap();
            }
            a
        };
        let line = match *ir {
            Label(p) => format!("b{p}:"),
            Jump(p) => format!("br label %b{p}"),
            Branch(v, t, f) => format!("br i1 %v{v}, label %b{t}, label %b{f}"),
            Exit(v) => format!("ret i64 %v{v}"),
            Read(r) => format!("%v{n} = load i64, ptr %r{r}"),
            Write(r, v) => format!("store i64 %v{v}, ptr %r{r}"),
            Const(w, x) => format!("%v{n} = add i{w} 0, {x}"),
            Bin(op, w, a, b) => format!("%v{n} = {op} i{w} %v{a}, %v{b}"),
            Imm(op, w, a, b) => format!("%v{n} = {op} i{w} %v{a}, {b}"),
            Select(w, c, a, b) => format!("%v{n} = select i1 %v{c}, i{w} %v{a}, i{w} %v{b}"),
            Cast(op, w, a, t) => format!("%v{n} = {op} i{w} %v{a} to i{t}"),
            Swap(w, a) => format!("%v{n} = call i{w} @llvm.bswap.i{w}(i{w} %v{a})"),
            Address(a, k) => {
                format!("%p{n} = add i64 %v{a}, {k}\n%v{n} = inttoptr i64 %p{n} to ptr")
            }
            Load(w, a) => format!("%v{n} = load i{w}, ptr %v{a}, align 1"),
            Store(w, a, v) => format!("store i{w} %v{v}, ptr %v{a}, align 1"),
            Atomic(op, w, a, v, cmp) => {
                let mask = w / 8 - 1;
                writeln!(s,"%low{n} = and i64 %p{a}, {mask}\n%ok{n} = icmp eq i64 %low{n}, 0\nbr i1 %ok{n}, label %atomic{n}, label %fail\natomic{n}:").unwrap();
                if op == "cmpxchg" {
                    format!("%pair{n} = cmpxchg ptr %v{a}, i{w} %v{cmp}, i{w} %v{v} seq_cst seq_cst\n%v{n} = extractvalue {{i{w}, i1}} %pair{n}, 0")
                } else {
                    format!("%v{n} = atomicrmw {op} ptr %v{a}, i{w} %v{v} seq_cst")
                }
            }
            Local(p) => {
                let a = args(&mut s, 9);
                format!("%v{n} = call i64 @run(ptr %e, i32 {p}{a})")
            }
            Helper(k) | Slot(k) => {
                let helper = matches!(ir, Helper(_));
                let (field, count, ty) = if helper { (0, 1, "ptr") } else { (3, 2, "i64") };
                writeln!(
                    s,
                    "%has{n} = icmp ne ptr %e, null
br i1 %has{n}, label %env{n}, label %fail
env{n}:
%cp{n} = getelementptr %env, ptr %e, i32 0, i32 {count}
%c{n} = load i32, ptr %cp{n}
%tp{n} = getelementptr %env, ptr %e, i32 0, i32 {field}
%t{n} = load ptr, ptr %tp{n}
%bound{n} = icmp ugt i32 %c{n}, {k}
%present{n} = icmp ne ptr %t{n}, null
%ok{n} = and i1 %bound{n}, %present{n}
br i1 %ok{n}, label %lookup{n}, label %fail
lookup{n}:
%slot{n} = getelementptr {ty}, ptr %t{n}, i64 {k}"
                )
                .unwrap();
                if helper {
                    let a = args(&mut s, 5);
                    format!(
                        "%fn{n} = load ptr, ptr %slot{n}
%valid{n} = icmp ne ptr %fn{n}, null
br i1 %valid{n}, label %invoke{n}, label %fail
invoke{n}:
%v{n} = call i64 %fn{n}({})",
                        &a[2..]
                    )
                } else {
                    format!("%v{n} = load i64, ptr %slot{n}")
                }
            }
        };
        writeln!(s, "{line}").unwrap();
    }
    s.push_str("}\n");
    s
}

pub fn emit_llvm_ir(bytes: &[u8]) -> Option<String> {
    lower(bytes).as_ref().map(render)
}

pub fn compile_aot(bytes: &[u8], arch: u16) -> io::Result<Vec<u8>> {
    let triple = match arch {
        1 => "-mtriple=x86_64-linux-gnu",
        2 => "-mtriple=aarch64-linux-gnu",
        _ => return Err(io::Error::other("bad arch")),
    };
    let m = lower(bytes).ok_or_else(|| io::Error::other("invalid bytecode"))?;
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
        fs::write(dir.join("in.ll"), render(&m))?;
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
        for x in [0, size, m.helpers, m.slots.len() as u32, 0, 0] {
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

unsafe fn export(p: *const u8, len: usize, arch: u16, out: *mut Buffer) -> i32 {
    if p.is_null() || out.is_null() || len > 8_000_000 {
        return -1;
    }
    let b = slice::from_raw_parts(p, len);
    let result = if arch == 0 {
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
pub unsafe extern "C" fn llvmbpf_compile_aot(
    p: *const u8,
    len: usize,
    arch: u16,
    out: *mut Buffer,
) -> i32 {
    if arch == 0 {
        return -1;
    }
    export(p, len, arch, out)
}
/// # Safety
/// Input spans len bytes and out points to fresh buffer storage.
#[no_mangle]
pub unsafe extern "C" fn llvmbpf_emit_llvm_ir(p: *const u8, len: usize, out: *mut Buffer) -> i32 {
    export(p, len, 0, out)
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
