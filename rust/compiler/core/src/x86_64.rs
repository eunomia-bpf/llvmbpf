// System V. RBP points just above the stack at eleven register slots and env.
// RAX and RCX hold operands. RDX holds effective addresses or division high bits.
use super::native::{bytes, word};
use super::{Alu, Arg, Bpf, Pred, Rmw, Vec};

pub(crate) fn frame(code: &mut Vec<u8>, local: bool) {
    if local {
        bytes(code, &[0x49, 0x89, 0xeb]); // r11 = caller register file
    } else {
        bytes(code, &[0x49, 0x89, 0xf8]); // preserve mem across rep stosq
    }
    bytes(code, &[0x55, 0x48, 0x81, 0xec, 0x60, 2, 0, 0]);
    bytes(code, &[0x48, 0x8d, 0xac, 0x24, 0, 2, 0, 0]);
    bytes(
        code,
        &[
            0x48, 0x89, 0xe7, 0x31, 0xc0, 0xb9, 76, 0, 0, 0, 0xf3, 0x48, 0xab,
        ],
    );
    if local {
        // Copy r1 through r9, leaving the caller's slots intact.
        bytes(code, &[0x49, 0x8d, 0x73, 8, 0x48, 0x8d, 0x7d, 8]);
        bytes(
            code,
            &[0xb9, 9, 0, 0, 0, 0xf3, 0x48, 0xa5, 0x49, 0x8b, 0x53, 88],
        );
    } else {
        bytes(code, &[0x4c, 0x89, 0x45, 8, 0x48, 0x89, 0x75, 16]);
    }
    bytes(code, &[0x48, 0x89, 0x6d, 80, 0x48, 0x89, 0x55, 88]);
}

fn leave(code: &mut Vec<u8>) {
    bytes(code, &[0x48, 0x8d, 0x65, 96, 0x5d, 0xc3]);
}

// A failed guard returns zero from the current invocation.
fn guard(code: &mut Vec<u8>, condition: u8) {
    bytes(code, &[condition, 8, 0x31, 0xc0]);
    leave(code);
}

fn read(code: &mut Vec<u8>, reg: u8) {
    bytes(code, &[0x48, 0x8b, 0x45, reg * 8]);
}

fn write(code: &mut Vec<u8>, reg: u8) {
    bytes(code, &[0x48, 0x89, 0x45, reg * 8]);
}

fn operand(code: &mut Vec<u8>, arg: &Arg) {
    match arg {
        Arg::Reg(r) => bytes(code, &[0x48, 0x8b, 0x4d, *r * 8]),
        Arg::Imm(n) => {
            bytes(code, &[0x48, 0xc7, 0xc1]);
            word(code, *n as u32);
        }
    }
}

fn width(code: &mut Vec<u8>, wide: bool) {
    if wide {
        code.push(0x48);
    }
}

fn division(code: &mut Vec<u8>, wide: bool, signed: bool, rem: bool) {
    // Each REX.W prefix adds one byte. Account for all short jumps before
    // writing anything so no displacement needs a mutable backpatch.
    let rex = if wide { 1 } else { 0 };
    let transfer = if rem { 2 + rex } else { 0 };
    let divide = if signed { 3 + 2 * rex } else { 4 + rex };
    let ordinary = divide + transfer;
    let overflow_guard = if signed { 9 + 2 * rex } else { 0 };

    width(code, wide);
    bytes(code, &[0x85, 0xc9, 0x75, if rem && wide { 2 } else { 4 }]);
    // Zero divisor: retain the dividend for remainder, clear it for quotient.
    if !rem {
        bytes(code, &[0x31, 0xc0]);
    } else if !wide {
        bytes(code, &[0x89, 0xc0]);
    }
    bytes(code, &[0xeb, overflow_guard + ordinary]);
    if signed {
        // Negation wraps, including MIN / -1, and never raises #DE.
        width(code, wide);
        bytes(code, &[0x83, 0xf9, 0xff, 0x75, 4 + rex]);
        width(code, wide);
        if rem {
            bytes(code, &[0x31, 0xc0]);
        } else {
            bytes(code, &[0xf7, 0xd8]);
        }
        bytes(code, &[0xeb, ordinary]);
        width(code, wide);
        code.push(0x99);
    } else {
        bytes(code, &[0x31, 0xd2]);
    }
    width(code, wide);
    bytes(code, &[0xf7, if signed { 0xf9 } else { 0xf1 }]);
    if rem {
        width(code, wide);
        bytes(code, &[0x89, 0xd0]);
    }
}

fn arithmetic(code: &mut Vec<u8>, wide: bool, op: &Alu) {
    if let Alu::Div(signed, rem) = op {
        division(code, wide, *signed, *rem);
        return;
    }
    width(code, wide);
    match op {
        Alu::Add => bytes(code, &[0x01, 0xc8]),
        Alu::Sub => bytes(code, &[0x29, 0xc8]),
        Alu::Mul => bytes(code, &[0x0f, 0xaf, 0xc1]),
        Alu::Or => bytes(code, &[0x09, 0xc8]),
        Alu::And => bytes(code, &[0x21, 0xc8]),
        Alu::Xor => bytes(code, &[0x31, 0xc8]),
        Alu::Lsh => bytes(code, &[0xd3, 0xe0]),
        Alu::Rsh => bytes(code, &[0xd3, 0xe8]),
        Alu::Arsh => bytes(code, &[0xd3, 0xf8]),
        Alu::Neg => bytes(code, &[0xf7, 0xd8]),
        Alu::Mov => bytes(code, &[0x89, 0xc8]),
        Alu::Sx(8) => bytes(code, &[0x0f, 0xbe, 0xc1]),
        Alu::Sx(16) => bytes(code, &[0x0f, 0xbf, 0xc1]),
        Alu::Sx(_) => bytes(code, &[0x63, 0xc1]),
        Alu::Div(..) => (),
    }
}

fn condition(pred: &Pred) -> u8 {
    match pred {
        Pred::Eq => 0x84,
        Pred::Set | Pred::Ne => 0x85,
        Pred::Ugt => 0x87,
        Pred::Uge => 0x83,
        Pred::Ult => 0x82,
        Pred::Ule => 0x86,
        Pred::Sgt => 0x8f,
        Pred::Sge => 0x8d,
        Pred::Slt => 0x8c,
        Pred::Sle => 0x8e,
    }
}

fn relative(code: &mut Vec<u8>, dest: usize) {
    let delta = dest as i64 - code.len() as i64 - 4;
    word(code, delta as u32);
}

fn address(code: &mut Vec<u8>, base: u8, off: i16) {
    bytes(code, &[0x48, 0x8b, 0x55, base * 8, 0x48, 0x81, 0xc2]);
    word(code, off as u32);
}

fn atomic(code: &mut Vec<u8>, wide: bool, src: u8, op: &Rmw, fetch: bool) {
    bytes(code, &[0xf6, 0xc2, if wide { 7 } else { 3 }]);
    guard(code, 0x74);
    bytes(code, &[0x48, 0x8b, 0x4d, src * 8]);
    if matches!(op, Rmw::Cmp) {
        read(code, 0);
        code.push(0xf0);
        width(code, wide);
        bytes(code, &[0x0f, 0xb1, 0x0a]);
        if !wide {
            bytes(code, &[0x89, 0xc0]);
        }
        write(code, 0);
    } else {
        // Use the observed value returned in RAX on a failed CMPXCHG.
        width(code, wide);
        bytes(code, &[0x8b, 2]);
        let retry = code.len();
        width(code, wide);
        bytes(code, &[0x89, 0xc6]);
        let opcode = match op {
            Rmw::Add => 1,
            Rmw::Or => 9,
            Rmw::And => 0x21,
            Rmw::Xor => 0x31,
            _ => 0x89,
        };
        width(code, wide);
        bytes(code, &[opcode, 0xce, 0xf0]);
        width(code, wide);
        bytes(code, &[0x0f, 0xb1, 0x32, 0x75]);
        code.push((retry as i64 - code.len() as i64 - 1) as u8);
        if fetch {
            write(code, src);
        }
    }
}

fn lookup(code: &mut Vec<u8>, id: u32, helper: bool) {
    read(code, 11);
    bytes(code, &[0x48, 0x85, 0xc0]);
    guard(code, 0x75);
    code.push(0xb9);
    word(code, id);
    bytes(code, &[0x39, 0x48, if helper { 8 } else { 12 }]);
    guard(code, 0x77);
    bytes(
        code,
        &[
            0x48,
            0x8b,
            0x40,
            if helper { 0 } else { 16 },
            0x48,
            0x85,
            0xc0,
        ],
    );
    guard(code, 0x75);
    bytes(code, &[0x48, 0x8b, 0x04, 0xc8]);
    if helper {
        bytes(code, &[0x48, 0x85, 0xc0]);
        guard(code, 0x75);
        bytes(
            code,
            &[
                0x48, 0x8b, 0x7d, 8, 0x48, 0x8b, 0x75, 16, 0x48, 0x8b, 0x55, 24,
            ],
        );
        bytes(
            code,
            &[0x48, 0x8b, 0x4d, 32, 0x4c, 0x8b, 0x45, 40, 0xff, 0xd0],
        );
    }
}

pub(crate) fn emit(code: &mut Vec<u8>, op: &Bpf, dest: usize) {
    match op {
        Bpf::Arithmetic(wide, alu, dst, arg) => {
            read(code, *dst);
            operand(code, arg);
            arithmetic(code, *wide, alu);
            write(code, *dst);
        }
        Bpf::Endian(dst, bits, swap) => {
            read(code, *dst);
            if *swap {
                match bits {
                    16 => bytes(code, &[0x66, 0xc1, 0xc0, 8]),
                    32 => bytes(code, &[0x0f, 0xc8]),
                    _ => bytes(code, &[0x48, 0x0f, 0xc8]),
                }
            }
            match bits {
                16 => bytes(code, &[0x0f, 0xb7, 0xc0]),
                32 => bytes(code, &[0x89, 0xc0]),
                _ => (),
            }
            write(code, *dst);
        }
        Bpf::Branch(wide, pred, dst, arg, _) => {
            read(code, *dst);
            operand(code, arg);
            width(code, *wide);
            let cmp = if matches!(pred, Pred::Set) {
                0x85
            } else {
                0x39
            };
            bytes(code, &[cmp, 0xc8, 0x0f, condition(pred)]);
            relative(code, dest);
        }
        Bpf::Jump(_) => {
            code.push(0xe9);
            relative(code, dest);
        }
        Bpf::Load(dst, base, off, bits, sign) => {
            address(code, *base, *off);
            match (bits, sign) {
                (8, false) => bytes(code, &[0x0f, 0xb6, 2]),
                (16, false) => bytes(code, &[0x0f, 0xb7, 2]),
                (32, false) => bytes(code, &[0x8b, 2]),
                (8, true) => bytes(code, &[0x48, 0x0f, 0xbe, 2]),
                (16, true) => bytes(code, &[0x48, 0x0f, 0xbf, 2]),
                (32, true) => bytes(code, &[0x48, 0x63, 2]),
                _ => bytes(code, &[0x48, 0x8b, 2]),
            }
            write(code, *dst);
        }
        Bpf::Store(base, off, bits, arg) => {
            address(code, *base, *off);
            operand(code, arg);
            match bits {
                8 => bytes(code, &[0x88, 0x0a]),
                16 => bytes(code, &[0x66, 0x89, 0x0a]),
                32 => bytes(code, &[0x89, 0x0a]),
                _ => bytes(code, &[0x48, 0x89, 0x0a]),
            }
        }
        Bpf::Atomic(base, off, wide, src, rmw, fetch) => {
            address(code, *base, *off);
            atomic(code, *wide, *src, rmw, *fetch);
        }
        Bpf::Immediate(dst, value) => {
            bytes(code, &[0x48, 0xb8]);
            bytes(code, &value.to_le_bytes());
            write(code, *dst);
        }
        Bpf::Slot(dst, id) => {
            lookup(code, *id, false);
            write(code, *dst);
        }
        Bpf::Helper(id) => {
            lookup(code, *id, true);
            write(code, 0);
        }
        Bpf::Local(_) => {
            // Call a private frame setup stub, skipping it on return.
            bytes(code, &[0xe8, 6, 0, 0, 0]);
            write(code, 0);
            bytes(code, &[0xeb, 0]);
            let skip = code.len() - 1;
            frame(code, true);
            code.push(0xe9);
            relative(code, dest);
            code[skip] = (code.len() - skip - 1) as u8;
        }
        Bpf::Exit => {
            read(code, 0);
            leave(code);
        }
    }
}
