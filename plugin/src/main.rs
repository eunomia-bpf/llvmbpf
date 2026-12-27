pub mod logic;

#[cfg(not(charon))]
mod app {
    use crate::logic::{execute_plugin, PluginOs, PluginResult};
    use llvmbpf_runtime::{llvmbpf_rt_exec, Env, Image};
    use std::{
        env,
        ffi::OsString,
        io::{self, Read, Write},
        process::{Command, ExitCode, Stdio},
    };

    struct StdPluginOs {
        qemu: Option<OsString>,
        err: Option<String>,
    }

    impl PluginOs for StdPluginOs {
        fn compile_aot(&mut self, code: &[u8], arch: u16) -> Option<Vec<u8>> {
            llvmbpf_compiler::compile_aot(code, arch)
                .map_err(|e| self.err = Some(e.to_string()))
                .ok()
        }
        fn exec_qemu(&mut self, image: &[u8], arg: &[u8]) -> i32 {
            let Some(plugin) = self.qemu.as_ref() else {
                self.err = Some("missing VBPF_AARCH64_PLUGIN".to_owned());
                return 1;
            };
            let Ok(arg_str) = std::str::from_utf8(arg) else {
                self.err = Some("invalid utf-8 memory argument".to_owned());
                return 1;
            };
            let mut child = match Command::new("qemu-aarch64")
                .args(["-L", "/usr/aarch64-linux-gnu"])
                .arg(plugin)
                .arg(arg_str)
                .stdin(Stdio::piped())
                .spawn()
            {
                Ok(c) => c,
                Err(e) => {
                    self.err = Some(e.to_string());
                    return 1;
                }
            };
            if let Some(mut stdin) = child.stdin.take() {
                if let Err(e) = stdin.write_all(image) {
                    self.err = Some(e.to_string());
                    let _ = child.wait();
                    return 1;
                }
            }
            match child.wait() {
                Ok(status) => status.code().unwrap_or(1),
                Err(e) => {
                    self.err = Some(e.to_string());
                    1
                }
            }
        }
        fn run_native(&mut self, image: &[u8], mem: &mut [u8]) -> Option<u64> {
            let code = Image::load(image, 1 << 26).or_else(|| {
                self.err = Some("invalid image or wrong architecture".to_owned());
                None
            })?;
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

    fn main() -> ExitCode {
        let arg = env::args().nth(1).unwrap_or_default();
        let mut input = Vec::new();
        if let Err(e) = io::stdin().read_to_end(&mut input) {
            eprintln!("llvmbpf-conformance-plugin: {e}");
            return ExitCode::FAILURE;
        }
        let qemu = env::var_os("VBPF_AARCH64_PLUGIN");
        let has_qemu = qemu.is_some();
        let mut os = StdPluginOs { qemu, err: None };
        match execute_plugin(
            &mut os,
            cfg!(target_arch = "aarch64"),
            has_qemu,
            &input,
            arg.as_bytes(),
        ) {
            PluginResult::Exit(0) => ExitCode::SUCCESS,
            PluginResult::Exit(code) => {
                if let Some(err) = os.err {
                    eprintln!("llvmbpf-conformance-plugin: {err}");
                }
                std::process::exit(code);
            }
            PluginResult::InvalidHex => {
                eprintln!("llvmbpf-conformance-plugin: invalid hexadecimal byte input");
                ExitCode::FAILURE
            }
            PluginResult::CompileFailed => {
                eprintln!(
                    "llvmbpf-conformance-plugin: {}",
                    os.err.as_deref().unwrap_or("compile failed")
                );
                ExitCode::FAILURE
            }
            PluginResult::LoadFailed => {
                eprintln!(
                    "llvmbpf-conformance-plugin: {}",
                    os.err.as_deref().unwrap_or("invalid image")
                );
                ExitCode::FAILURE
            }
        }
    }
    pub fn run() -> ExitCode {
        main()
    }
}

#[cfg(not(charon))]
fn main() -> std::process::ExitCode {
    app::run()
}

#[cfg(charon)]
fn main() {}
