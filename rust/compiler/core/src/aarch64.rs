// AAPCS64. x29 points to the register file above a 512-byte BPF stack.
// x9 and x10 are operands, x11 holds an address or the division quotient.
use super::native::word;
use super::{Alu, Arg, Bpf, Pred, Rmw, Vec};

fn read(code: &mut Vec<u8>, reg: u8, target: u32) {
    word(code, 0xf94003a0 | (reg as u32) << 10 | target);
}

fn write(code: &mut Vec<u8>, reg: u8, source: u32) {
    word(code, 0xf90003a0 | (reg as u32) << 10 | source);
}

pub(crate) fn frame(code: &mut Vec<u8>, local: bool) {
    if local {
        word(code, 0xaa1d03ec); // retain parent in x12
    }
    word(code, 0xa9bf7bfd);
    word(code, 0xd10983ff);
    word(code, 0x910803fd);
    word(code, 0x910003e9);
    word(code, 0xd28004ca); // 38 pairs
    word(code, 0xa8817d3f);
    word(code, 0xf100054a);
    word(code, 0x54ffffc1);
    if local {
        let mut reg = 1;
        while reg <= 9 {
            word(code, 0xf9400180 | (reg as u32) << 10);
            write(code, reg, 0);
            reg += 1;
        }
        word(code, 0xf9402d82); // env from parent
    } else {
        write(code, 1, 0);
        write(code, 2, 1);
    }
    write(code, 10, 29);
    write(code, 11, 2);
}

fn leave(code: &mut Vec<u8>) {
    word(code, 0x910983ff);
    word(code, 0xa8c17bfd);
    word(code, 0xd65f03c0);
}

fn guard(code: &mut Vec<u8>, condition: u32) {
    word(code, 0x540000a0 | condition);
    word(code, 0xd2800000);
    leave(code);
}

fn constant(code: &mut Vec<u8>, value: u32) {
    word(code, 0x5280000a | (value & 65535) << 5);
    word(code, 0x72a0000a | (value >> 16) << 5);
}

fn operand(code: &mut Vec<u8>, arg: &Arg) {
    match arg {
        Arg::Reg(reg) => read(code, *reg, 10),
        Arg::Imm(n) => {
            constant(code, *n as u32);
            word(code, 0x93407d4a); // sxtw x10,w10
        }
    }
}

fn arithmetic(code: &mut Vec<u8>, wide: bool, op: &Alu) {
    let size = if wide { 1 << 31 } else { 0 };
    let instruction = match op {
        Alu::Add => 0x0b0a0129,
        Alu::Sub => 0x4b0a0129,
        Alu::Mul => 0x1b0a7d29,
        Alu::Or => 0x2a0a0129,
        Alu::And => 0x0a0a0129,
        Alu::Xor => 0x4a0a0129,
        Alu::Lsh => 0x1aca2129,
        Alu::Rsh => 0x1aca2529,
        Alu::Arsh => 0x1aca2929,
        Alu::Neg => 0x4b0903e9,
        Alu::Mov => 0x2a0a03e9,
        Alu::Sx(8) => {
            if wide {
                0x93401d49
            } else {
                0x13001d49
            }
        }
        Alu::Sx(16) => {
            if wide {
                0x93403d49
            } else {
                0x13003d49
            }
        }
        Alu::Sx(_) => 0x93407d49,
        Alu::Div(signed, rem) => {
            // SDIV already wraps MIN/-1. Both divides return zero for a
            // zero divisor, so MSUB also gives the required remainder.
            let div = if *signed { 0x1aca0d2b } else { 0x1aca092b };
            word(code, size | div);
            if *rem {
                0x1b0aa569
            } else {
                0x2a0b03e9
            }
        }
    };
    word(code, size | instruction);
}

fn address(code: &mut Vec<u8>, base: u8, off: i16) {
    read(code, base, 11);
    constant(code, off as u32);
    word(code, 0x8b2ac16b);
}

fn atomic(code: &mut Vec<u8>, wide: bool, src: u8, op: &Rmw, fetch: bool) {
    let size = if wide { 1 << 30 } else { 0 };
    let sf = if wide { 1 << 31 } else { 0 };
    word(code, if wide { 0xf240097f } else { 0xf240057f });
    guard(code, 0);
    read(code, src, 10);
    read(code, 0, 14);
    word(code, 0xd5033bbf); // dmb ish
    word(code, size | 0x885ffd69); // ldaxr
    let update = match op {
        Rmw::Add => 0x0b0a012c,
        Rmw::And => 0x0a0a012c,
        Rmw::Or => 0x2a0a012c,
        Rmw::Xor => 0x4a0a012c,
        Rmw::Xchg => 0x2a0a03ec,
        Rmw::Cmp => {
            word(code, sf | 0x6b0e013f);
            word(code, 0x54000081); // mismatch skips the store and retry
            0x2a0a03ec
        }
    };
    word(code, sf | update);
    word(code, size | 0x880dfd6c); // stlxr
    let cmp = matches!(op, Rmw::Cmp);
    word(code, if cmp { 0x35ffff6d } else { 0x35ffffad });
    word(code, 0xd5033bbf);
    if fetch {
        write(code, if cmp { 0 } else { src }, 9);
    }
}

fn condition(pred: &Pred) -> u32 {
    match pred {
        Pred::Eq => 0,
        Pred::Set | Pred::Ne => 1,
        Pred::Ugt => 8,
        Pred::Uge => 2,
        Pred::Ult => 3,
        Pred::Ule => 9,
        Pred::Sgt => 12,
        Pred::Sge => 10,
        Pred::Slt => 11,
        Pred::Sle => 13,
    }
}

fn jump(code: &mut Vec<u8>, dest: usize) {
    let delta = (dest as i64 - code.len() as i64) / 4;
    word(code, 0x14000000 | (delta as u32 & 0x03ffffff));
}

fn lookup(code: &mut Vec<u8>, id: u32, helper: bool) {
    read(code, 11, 9);
    word(code, 0xf100013f);
    guard(code, 1);
    constant(code, id);
    word(code, if helper { 0xb940092b } else { 0xb9400d2b });
    word(code, 0x6b0a017f);
    guard(code, 8);
    word(code, if helper { 0xf9400129 } else { 0xf9400929 });
    word(code, 0xf100013f);
    guard(code, 1);
    word(code, 0xf86a7929);
    if helper {
        word(code, 0xf100013f);
        guard(code, 1);
        read(code, 1, 0);
        read(code, 2, 1);
        read(code, 3, 2);
        read(code, 4, 3);
        read(code, 5, 4);
        word(code, 0xd63f0120);
    }
}

pub(crate) fn emit(code: &mut Vec<u8>, op: &Bpf, dest: usize) {
    match op {
        Bpf::Arithmetic(wide, alu, dst, arg) => {
            read(code, *dst, 9);
            operand(code, arg);
            arithmetic(code, *wide, alu);
            write(code, *dst, 9);
        }
        Bpf::Endian(dst, bits, swap) => {
            read(code, *dst, 9);
            match (bits, swap) {
                (16, reverse) => {
                    if *reverse {
                        word(code, 0x5ac00529);
                    }
                    word(code, 0x53003d29);
                }
                (32, true) => word(code, 0x5ac00929),
                (32, false) => word(code, 0x2a0903e9),
                (64, true) => word(code, 0xdac00d29),
                _ => (),
            }
            write(code, *dst, 9);
        }
        Bpf::Branch(wide, pred, dst, arg, _) => {
            read(code, *dst, 9);
            operand(code, arg);
            let cmp = if matches!(pred, Pred::Set) {
                0x6a0a013f
            } else {
                0x6b0a013f
            };
            word(code, cmp | if *wide { 1 << 31 } else { 0 });
            // Invert a short conditional over a full-range B.
            word(code, 0x54000040 | (condition(pred) ^ 1));
            jump(code, dest);
        }
        Bpf::Jump(_) => jump(code, dest),
        Bpf::Load(dst, base, off, bits, sign) => {
            address(code, *base, *off);
            let load = match (bits, sign) {
                (8, false) => 0x39400169,
                (16, false) => 0x79400169,
                (32, false) => 0xb9400169,
                (8, true) => 0x39800169,
                (16, true) => 0x79800169,
                (32, true) => 0xb9800169,
                _ => 0xf9400169,
            };
            word(code, load);
            write(code, *dst, 9);
        }
        Bpf::Store(base, off, bits, arg) => {
            address(code, *base, *off);
            operand(code, arg);
            let store = match bits {
                8 => 0x3900016a,
                16 => 0x7900016a,
                32 => 0xb900016a,
                _ => 0xf900016a,
            };
            word(code, store);
        }
        Bpf::Atomic(base, off, wide, src, rmw, fetch) => {
            address(code, *base, *off);
            atomic(code, *wide, *src, rmw, *fetch);
        }
        Bpf::Immediate(dst, value) => {
            let mut half = 0;
            while half < 4 {
                let part = (*value as u64 >> (16 * half)) as u32 & 65535;
                let opcode = if half == 0 { 0xd2800009 } else { 0xf2800009 };
                word(code, opcode | (half << 21) | (part << 5));
                half += 1;
            }
            write(code, *dst, 9);
        }
        Bpf::Slot(dst, id) => {
            lookup(code, *id, false);
            write(code, *dst, 9);
        }
        Bpf::Helper(id) => {
            lookup(code, *id, true);
            write(code, 0, 0);
        }
        Bpf::Local(_) => {
            word(code, 0x94000003); // bl to the inline setup stub
            write(code, 0, 0);
            word(code, 0x14000020); // resume past the stub and its B
            frame(code, true);
            jump(code, dest);
        }
        Bpf::Exit => {
            read(code, 0, 0);
            leave(code);
        }
    }
}
