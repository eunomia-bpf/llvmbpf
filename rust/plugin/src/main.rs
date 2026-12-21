use llvmbpf_runtime::{llvmbpf_rt_exec, Env, Image};
use std::{
    env,
    io::{self, Read, Write},
    process::{Command, Stdio},
};

fn hex(text: &str) -> Vec<u8> {
    text.split_ascii_whitespace()
        .map(|b| u8::from_str_radix(b, 16).unwrap())
        .collect()
}

fn main() {
    let arg = env::args().nth(1).unwrap_or_default();
    let mut input = Vec::new();
    io::stdin().read_to_end(&mut input).unwrap();
    let llvm = env::var_os("VBPF_LLVM").is_some();
    let image = if cfg!(target_arch = "aarch64") {
        input
    } else {
        let bytes = hex(std::str::from_utf8(&input).unwrap());
        let qemu = env::var_os("VBPF_AARCH64_PLUGIN");
        let arch = if qemu.is_some() { 2 } else { 1 };
        let image = if llvm {
            llvmbpf_compiler::compile_aot(&bytes, arch).unwrap()
        } else {
            llvmbpf_compiler::compile_native(&bytes, arch).unwrap()
        };
        if let Some(plugin) = qemu {
            let mut child = Command::new("qemu-aarch64")
                .args(["-L", "/usr/aarch64-linux-gnu"])
                .arg(plugin)
                .arg(arg)
                .stdin(Stdio::piped())
                .spawn()
                .unwrap();
            child.stdin.take().unwrap().write_all(&image).unwrap();
            std::process::exit(child.wait().unwrap().code().unwrap_or(1));
        }
        image
    };
    let load = if llvm {
        Image::load_trusted_aot
    } else {
        Image::load
    };
    let code = load(&image, 1 << 26).unwrap();
    let mut memory = hex(&arg);
    let mut helpers = [None; 6];
    unsafe extern "C" fn noop(_: u64, _: u64, _: u64, _: u64, _: u64) -> u64 {
        0
    }
    helpers[5] = Some(noop as llvmbpf_runtime::Helper);
    let table = Env {
        helpers: helpers.as_ptr(),
        helper_count: 6,
        lddw_count: 0,
        lddw_values: std::ptr::null(),
    };
    let result =
        unsafe { llvmbpf_rt_exec(&code, memory.as_mut_ptr().cast(), memory.len(), &table) };
    println!("{result:x}");
}
