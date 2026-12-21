use llvmbpf_compiler::{compile_aot, emit_llvm_ir};
use llvmbpf_runtime::{llvmbpf_rt_exec, Image};
use std::{
    env, fs,
    io::{self, Write},
    process::{Command, Stdio},
    ptr,
};

const USAGE: &str = "usage: llvmbpf emit-ir <prog.bin>
       llvmbpf compile-aot <prog.bin> <out.vbpf> [--arch x86_64|aarch64]
       llvmbpf run <prog.vbpf> [mem_hex]
Only run trusted native images with valid memory accesses.";

fn emit(input: &str) -> io::Result<()> {
    let ir = emit_llvm_ir(&fs::read(input)?).ok_or_else(|| io::Error::other("invalid bytecode"))?;
    let mut verifier = Command::new("opt")
        .args(["-passes=verify", "-disable-output", "-"])
        .stdin(Stdio::piped())
        .spawn()?;
    let written = verifier.stdin.take().unwrap().write_all(ir.as_bytes());
    if !verifier.wait()?.success() {
        return Err(io::Error::other("LLVM verification failed"));
    }
    written?;
    io::stdout().write_all(ir.as_bytes())
}

fn compile(input: &str, output: &str, arch: &str) -> io::Result<()> {
    let target = match arch {
        "x86_64" => 1,
        "aarch64" => 2,
        _ => return Err(io::Error::other(USAGE)),
    };
    fs::write(output, compile_aot(&fs::read(input)?, target)?)
}

fn run(input: &str, hex: &str) -> io::Result<()> {
    if !hex.len().is_multiple_of(2) || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(io::Error::other("expected pairs of hexadecimal digits"));
    }
    let mut mem = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).map_err(io::Error::other))
        .collect::<io::Result<Vec<_>>>()?;
    let bytes = fs::read(input)?;
    let image = Image::load(&bytes, bytes.len())
        .ok_or_else(|| io::Error::other("invalid image or wrong architecture"))?;
    // The caller supplies trusted code for this buffer. No helper or slot table is installed.
    let result =
        unsafe { llvmbpf_rt_exec(&image, mem.as_mut_ptr().cast(), mem.len(), ptr::null()) };
    println!("{result}");
    Ok(())
}

fn execute() -> io::Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["--help" | "-h"] => {
            println!("{USAGE}");
            Ok(())
        }
        ["emit-ir", input] => emit(input),
        ["compile-aot", input, output] => compile(input, output, env::consts::ARCH),
        ["compile-aot", input, output, "--arch", arch] => compile(input, output, arch),
        ["run", input] => run(input, ""),
        ["run", input, hex] => run(input, hex),
        _ => Err(io::Error::other(USAGE)),
    }
}

fn main() -> std::process::ExitCode {
    match execute() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("llvmbpf: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}
