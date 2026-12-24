#[forbid(unsafe_code)]
pub mod logic;

#[cfg(not(charon))]
mod app {
    use crate::logic::{execute_cli, CliOs};
    use llvmbpf_compiler::{compile_aot, emit_llvm_ir};
    use llvmbpf_runtime::{llvmbpf_rt_exec, Image};
    use std::{
        env, fs,
        io::{self, Write},
        process::{Command, ExitCode, Stdio},
        ptr,
    };

    const USAGE: &str = "usage: llvmbpf emit-ir <prog.bin>
           llvmbpf compile-aot <prog.bin> <out.vbpf> [--arch x86_64|aarch64]
           llvmbpf run <prog.vbpf> [mem_hex]
    Only run trusted native images with valid memory accesses.";

    struct StdCliOs {
        err: Option<String>,
    }

    impl StdCliOs {
        fn path<'a>(&mut self, p: &'a [u8]) -> Option<&'a str> {
            std::str::from_utf8(p).ok().or_else(|| {
                self.err = Some("invalid utf-8 path".to_owned());
                None
            })
        }
    }

    impl CliOs for StdCliOs {
        fn read_file(&mut self, path: &[u8]) -> Option<Vec<u8>> {
            let p = self.path(path)?;
            fs::read(p).map_err(|e| self.err = Some(e.to_string())).ok()
        }
        fn write_file(&mut self, path: &[u8], data: &[u8]) -> bool {
            let Some(p) = self.path(path) else {
                return false;
            };
            fs::write(p, data)
                .map_err(|e| self.err = Some(e.to_string()))
                .is_ok()
        }
        fn emit_ir(&mut self, code: &[u8]) -> Option<Vec<u8>> {
            emit_llvm_ir(code).map(String::into_bytes).or_else(|| {
                self.err = Some("invalid bytecode".to_owned());
                None
            })
        }
        fn verify_ir(&mut self, ir: &[u8]) -> bool {
            let Ok(mut verifier) = Command::new("opt")
                .args(["-passes=verify", "-disable-output", "-"])
                .stdin(Stdio::piped())
                .spawn()
                .map_err(|e| self.err = Some(e.to_string()))
            else {
                return false;
            };
            let written = verifier.stdin.take().unwrap().write_all(ir);
            match verifier.wait() {
                Ok(status) if status.success() => {
                    written.map_err(|e| self.err = Some(e.to_string())).is_ok()
                }
                Ok(_) => {
                    self.err = Some("LLVM verification failed".to_owned());
                    false
                }
                Err(e) => {
                    self.err = Some(e.to_string());
                    false
                }
            }
        }
        fn compile_aot(&mut self, code: &[u8], arch: u16) -> Option<Vec<u8>> {
            compile_aot(code, arch)
                .map_err(|e| self.err = Some(e.to_string()))
                .ok()
        }
        fn run_image(&mut self, image: &[u8], mem: &mut [u8]) -> Option<u64> {
            let img = Image::load(image, image.len()).or_else(|| {
                self.err = Some("invalid image or wrong architecture".to_owned());
                None
            })?;
            // The caller supplies trusted code for this buffer. No helper or slot table is installed.
            Some(unsafe { llvmbpf_rt_exec(&img, mem.as_mut_ptr().cast(), mem.len(), ptr::null()) })
        }
        fn print_usage(&mut self) {
            println!("{USAGE}");
        }
        fn write_stdout(&mut self, data: &[u8]) -> bool {
            io::stdout()
                .write_all(data)
                .map_err(|e| self.err = Some(e.to_string()))
                .is_ok()
        }
        fn print_u64(&mut self, val: u64) {
            println!("{val}");
        }
    }

    fn main() -> ExitCode {
        let owned: Vec<String> = env::args().skip(1).collect();
        let slices: Vec<&[u8]> = owned.iter().map(String::as_bytes).collect();
        let mut os = StdCliOs { err: None };
        if execute_cli(&mut os, &slices, env::consts::ARCH.as_bytes()) {
            ExitCode::SUCCESS
        } else {
            eprintln!("llvmbpf: {}", os.err.as_deref().unwrap_or(USAGE));
            ExitCode::FAILURE
        }
    }
    pub fn run() -> std::process::ExitCode {
        main()
    }
}

#[cfg(not(charon))]
fn main() -> std::process::ExitCode {
    app::run()
}

#[cfg(charon)]
fn main() {}
