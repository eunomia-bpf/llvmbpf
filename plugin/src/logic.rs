#![forbid(unsafe_code)]
extern crate alloc;
use alloc::vec::Vec;

fn is_ws(b: u8) -> bool {
    b == b' ' || b == b'\t' || b == b'\n' || b == b'\r' || b == 0x0c
}

fn hex_nibble(b: u8) -> Option<u8> {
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

pub fn decode_ws_hex(input: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut i = 0;
    let mut ok = true;
    while ok && i < input.len() {
        while i < input.len() && is_ws(input[i]) {
            i += 1;
        }
        if i < input.len() {
            let start = i;
            while i < input.len() && !is_ws(input[i]) {
                i += 1;
            }
            let tok_len = i - start;
            if tok_len == 1 {
                if let Some(v) = hex_nibble(input[start]) {
                    out.push(v);
                } else {
                    ok = false;
                }
            } else if tok_len == 2 {
                match (hex_nibble(input[start]), hex_nibble(input[start + 1])) {
                    (Some(hi), Some(lo)) => out.push((hi << 4) | lo),
                    _ => ok = false,
                }
            } else {
                ok = false;
            }
        }
    }
    if ok {
        Some(out)
    } else {
        None
    }
}

pub trait PluginOs {
    fn compile_aot(&mut self, code: &[u8], arch: u16) -> Option<Vec<u8>>;
    fn exec_qemu(&mut self, image: &[u8], arg: &[u8]) -> i32;
    fn run_native(&mut self, image: &[u8], mem: &mut [u8]) -> Option<u64>;
    fn print_hex(&mut self, val: u64);
}

pub fn execute_plugin<O: PluginOs>(
    os: &mut O,
    is_aarch64: bool,
    has_qemu: bool,
    stdin_bytes: &[u8],
    arg_bytes: &[u8],
) -> Option<i32> {
    let image = if is_aarch64 {
        let mut copy = Vec::new();
        let mut i = 0;
        while i < stdin_bytes.len() {
            copy.push(stdin_bytes[i]);
            i += 1;
        }
        copy
    } else {
        let bytes = decode_ws_hex(stdin_bytes)?;
        let arch = if has_qemu { 2 } else { 1 };
        let img = os.compile_aot(&bytes, arch)?;
        if has_qemu {
            return Some(os.exec_qemu(&img, arg_bytes));
        }
        img
    };
    let mut memory = decode_ws_hex(arg_bytes)?;
    let result = os.run_native(&image, &mut memory)?;
    os.print_hex(result);
    Some(0)
}
