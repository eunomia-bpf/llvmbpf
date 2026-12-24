#[forbid(unsafe_code)]
pub mod logic;

#[cfg(not(charon))]
mod app {
    use crate::logic::{execute_plugin, PluginOs};
    use llvmbpf_runtime::{llvmbpf_rt_exec, Env, Image};
    use std::{
        env,
        ffi::OsString,
        io::{self, Read, Write},
        process::{Command, Stdio},
    };

    struct StdPluginOs {
        qemu: Option<OsString>,
    }

    impl PluginOs for StdPluginOs {
        fn compile_aot(&mut self, code: &[u8], arch: u16) -> Option<Vec<u8>> {
            llvmbpf_compiler::compile_aot(code, arch).ok()
        }
        fn exec_qemu(&mut self, image: &[u8], arg: &[u8]) -> i32 {
            let plugin = self.qemu.as_ref().unwrap();
            let arg_str = std::str::from_utf8(arg).unwrap();
            let mut child = Command::new("qemu-aarch64")
                .args(["-L", "/usr/aarch64-linux-gnu"])
                .arg(plugin)
                .arg(arg_str)
                .stdin(Stdio::piped())
                .spawn()
                .unwrap();
            child.stdin.take().unwrap().write_all(image).unwrap();
            child.wait().unwrap().code().unwrap_or(1)
        }
        fn run_native(&mut self, image: &[u8], mem: &mut [u8]) -> Option<u64> {
            let code = Image::load(image, 1 << 26)?;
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
            Some(unsafe { llvmbpf_rt_exec(&code, mem.as_mut_ptr().cast(), mem.len(), &table) })
        }
        fn print_hex(&mut self, val: u64) {
            println!("{val:x}");
        }
    }

    fn main() {
        let arg = env::args().nth(1).unwrap_or_default();
        let mut input = Vec::new();
        io::stdin().read_to_end(&mut input).unwrap();
        let qemu = env::var_os("VBPF_AARCH64_PLUGIN");
        let has_qemu = qemu.is_some();
        let mut os = StdPluginOs { qemu };
        let code = execute_plugin(
            &mut os,
            cfg!(target_arch = "aarch64"),
            has_qemu,
            &input,
            arg.as_bytes(),
        )
        .unwrap();
        if code != 0 {
            std::process::exit(code);
        }
    }
    pub fn run() {
        main()
    }
}

#[cfg(not(charon))]
fn main() {
    app::run()
}

#[cfg(charon)]
fn main() {}
