#![forbid(unsafe_code)]
extern crate alloc;
use alloc::vec::Vec;

#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(charon), derive(Debug))]
pub enum PluginResult {
    Exit(i32),
    InvalidHex,
    CompileFailed,
    LoadFailed,
}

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

fn parse_hex_u8(input: &[u8], start: usize, end: usize) -> Option<u8> {
    let mut i = start;
    if i < end && input[i] == b'+' {
        i += 1;
    }
    if i >= end {
        return None;
    }
    let mut val = 0u8;
    let mut ok = true;
    while ok && i < end {
        match hex_nibble(input[i]) {
            Some(d) => {
                if val > 15 {
                    ok = false;
                } else {
                    val = (val << 4) | d;
                }
            }
            None => ok = false,
        }
        i += 1;
    }
    if ok {
        Some(val)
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
            if let Some(v) = parse_hex_u8(input, start, i) {
                out.push(v);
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
) -> PluginResult {
    let image = if is_aarch64 {
        let mut copy = Vec::new();
        let mut i = 0;
        while i < stdin_bytes.len() {
            copy.push(stdin_bytes[i]);
            i += 1;
        }
        copy
    } else {
        let Some(bytes) = decode_ws_hex(stdin_bytes) else {
            return PluginResult::InvalidHex;
        };
        let arch = if has_qemu { 2 } else { 1 };
        let Some(img) = os.compile_aot(&bytes, arch) else {
            return PluginResult::CompileFailed;
        };
        if has_qemu {
            return PluginResult::Exit(os.exec_qemu(&img, arg_bytes));
        }
        img
    };
    let Some(mut memory) = decode_ws_hex(arg_bytes) else {
        return PluginResult::InvalidHex;
    };
    let Some(result) = os.run_native(&image, &mut memory) else {
        return PluginResult::LoadFailed;
    };
    os.print_hex(result);
    PluginResult::Exit(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_ws_hex_matches_from_str_radix() {
        assert_eq!(
            decode_ws_hex(b"  +f 0ff +00 0000a 2A \t\n "),
            Some(vec![0x0f, 0xff, 0x00, 0x0a, 0x2a])
        );
        assert_eq!(decode_ws_hex(b"   "), Some(vec![]));
        for bad in [
            b"+".as_slice(),
            b"++1",
            b"-1",
            b"100",
            b"0100",
            b"zz",
            b"0x10",
            b"\xff",
        ] {
            assert_eq!(decode_ws_hex(bad), None, "expected None for {bad:?}");
        }
        for tok in [
            "0", "f", "+f", "0ff", "+0ff", "000", "ff", "100", "+", "-0", "g",
        ] {
            let expected = u8::from_str_radix(tok, 16).ok().map(|v| vec![v]);
            assert_eq!(decode_ws_hex(tok.as_bytes()), expected, "mismatch on {tok}");
        }
    }
}
