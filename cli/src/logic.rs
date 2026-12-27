#![forbid(unsafe_code)]
extern crate alloc;
use alloc::vec::Vec;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum CliAction {
    Help,
    EmitIr,
    CompileAotHost,
    CompileAotExplicit,
    RunNoMem,
    RunWithMem,
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(charon), derive(Debug))]
pub enum CliStatus {
    Ok,
    Usage,
    InvalidHex,
    IoError,
}

fn bytes_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    let mut eq = true;
    while eq && i < a.len() {
        if a[i] != b[i] {
            eq = false;
        }
        i += 1;
    }
    eq
}

pub fn parse_arch_bytes(s: &[u8]) -> Option<u16> {
    if bytes_eq(s, b"x86_64") {
        Some(1)
    } else if bytes_eq(s, b"aarch64") {
        Some(2)
    } else {
        None
    }
}

pub fn hex_nibble(b: u8) -> Option<u8> {
    if matches!(b, 48..=57) {
        Some(b - b'0')
    } else if matches!(b, 97..=102) {
        Some(b - b'a' + 10)
    } else if matches!(b, 65..=70) {
        Some(b - b'A' + 10)
    } else {
        None
    }
}

pub fn decode_hex_pairs(hex: &[u8]) -> Option<Vec<u8>> {
    if (hex.len() & 1) != 0 {
        return None;
    }
    let mut out = Vec::new();
    let mut i = 0;
    let mut ok = true;
    while ok && i < hex.len() {
        match (hex_nibble(hex[i]), hex_nibble(hex[i + 1])) {
            (Some(hi), Some(lo)) => out.push((hi << 4) | lo),
            _ => ok = false,
        }
        i += 2;
    }
    if ok {
        Some(out)
    } else {
        None
    }
}

pub fn parse_cli_args(args: &[&[u8]]) -> Option<CliAction> {
    match args.len() {
        1 => {
            if bytes_eq(args[0], b"--help") || bytes_eq(args[0], b"-h") {
                Some(CliAction::Help)
            } else {
                None
            }
        }
        2 => {
            if bytes_eq(args[0], b"emit-ir") {
                Some(CliAction::EmitIr)
            } else if bytes_eq(args[0], b"run") {
                Some(CliAction::RunNoMem)
            } else {
                None
            }
        }
        3 => {
            if bytes_eq(args[0], b"compile-aot") {
                Some(CliAction::CompileAotHost)
            } else if bytes_eq(args[0], b"run") {
                Some(CliAction::RunWithMem)
            } else {
                None
            }
        }
        5 => {
            if bytes_eq(args[0], b"compile-aot") && bytes_eq(args[3], b"--arch") {
                Some(CliAction::CompileAotExplicit)
            } else {
                None
            }
        }
        _ => None,
    }
}

pub trait CliOs {
    fn read_file(&mut self, path: &[u8]) -> Option<Vec<u8>>;
    fn write_file(&mut self, path: &[u8], data: &[u8]) -> bool;
    fn emit_ir(&mut self, code: &[u8]) -> Option<Vec<u8>>;
    fn verify_ir(&mut self, ir: &[u8]) -> bool;
    fn compile_aot(&mut self, code: &[u8], arch: u16) -> Option<Vec<u8>>;
    fn run_image(&mut self, image: &[u8], mem: &mut [u8]) -> Option<u64>;
    fn print_usage(&mut self);
    fn write_stdout(&mut self, data: &[u8]) -> bool;
    fn print_u64(&mut self, val: u64);
}

fn run_compile_aot<O: CliOs>(os: &mut O, input: &[u8], output: &[u8], arch: &[u8]) -> CliStatus {
    let Some(target) = parse_arch_bytes(arch) else {
        return CliStatus::Usage;
    };
    let Some(code) = os.read_file(input) else {
        return CliStatus::IoError;
    };
    let Some(img) = os.compile_aot(&code, target) else {
        return CliStatus::IoError;
    };
    if os.write_file(output, &img) {
        CliStatus::Ok
    } else {
        CliStatus::IoError
    }
}

fn run_execute_image<O: CliOs>(os: &mut O, input: &[u8], hex: &[u8]) -> CliStatus {
    let Some(mut mem) = decode_hex_pairs(hex) else {
        return CliStatus::InvalidHex;
    };
    let Some(bytes) = os.read_file(input) else {
        return CliStatus::IoError;
    };
    let Some(result) = os.run_image(&bytes, &mut mem) else {
        return CliStatus::IoError;
    };
    os.print_u64(result);
    CliStatus::Ok
}

pub fn execute_cli<O: CliOs>(os: &mut O, args: &[&[u8]], host_arch: &[u8]) -> CliStatus {
    let Some(action) = parse_cli_args(args) else {
        return CliStatus::Usage;
    };
    match action {
        CliAction::Help => {
            os.print_usage();
            CliStatus::Ok
        }
        CliAction::EmitIr => {
            if args.len() < 2 {
                return CliStatus::Usage;
            }
            let Some(code) = os.read_file(args[1]) else {
                return CliStatus::IoError;
            };
            let Some(ir) = os.emit_ir(&code) else {
                return CliStatus::IoError;
            };
            if !os.verify_ir(&ir) {
                return CliStatus::IoError;
            }
            if os.write_stdout(&ir) {
                CliStatus::Ok
            } else {
                CliStatus::IoError
            }
        }
        CliAction::CompileAotHost => {
            if args.len() < 3 {
                return CliStatus::Usage;
            }
            run_compile_aot(os, args[1], args[2], host_arch)
        }
        CliAction::CompileAotExplicit => {
            if args.len() < 5 {
                return CliStatus::Usage;
            }
            run_compile_aot(os, args[1], args[2], args[4])
        }
        CliAction::RunNoMem => {
            if args.len() < 2 {
                return CliStatus::Usage;
            }
            run_execute_image(os, args[1], b"")
        }
        CliAction::RunWithMem => {
            if args.len() < 3 {
                return CliStatus::Usage;
            }
            run_execute_image(os, args[1], args[2])
        }
    }
}
