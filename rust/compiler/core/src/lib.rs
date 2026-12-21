#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;
use alloc::vec::Vec;

pub struct Insn {
    pub op: u8,
    pub dst: u8,
    pub src: u8,
    pub off: i16,
    pub imm: i32,
}

fn decode(b: &[u8], pc: usize) -> Insn {
    let p = pc * 8;
    Insn {
        op: b[p],
        dst: b[p + 1] & 15,
        src: b[p + 1] >> 4,
        off: i16::from_le_bytes([b[p + 2], b[p + 3]]),
        imm: i32::from_le_bytes([b[p + 4], b[p + 5], b[p + 6], b[p + 7]]),
    }
}

pub fn registers(dst: u8, src: u8, writes_dst: bool, writes_src: bool) -> bool {
    dst <= 10 && src <= 10 && (!writes_dst || dst != 10) && (!writes_src || src != 10)
}

fn writes_dst(op: u8) -> bool {
    matches!(op & 7, 1 | 4 | 7) || op == 24
}
fn writes_src(i: &Insn) -> bool {
    (i.op == 0xc3 || i.op == 0xdb) && i.imm & 1 != 0 && i.imm != 0xf1
}

fn valid(i: &Insn) -> bool {
    let c = i.op & 7;
    let k = i.op >> 4;
    let x = i.op & 8 != 0;
    if !registers(i.dst, i.src, writes_dst(i.op), writes_src(i)) {
        return false;
    }
    let operand = if x { i.imm == 0 } else { i.src == 0 };
    match i.op {
        0x18 => i.src <= 6 && i.off == 0,
        0x61 | 0x69 | 0x71 | 0x79 | 0x81 | 0x89 | 0x91 | 0x63 | 0x6b | 0x73 | 0x7b => i.imm == 0,
        0x62 | 0x6a | 0x72 | 0x7a => i.src == 0,
        0xc3 | 0xdb => matches!(
            i.imm,
            0 | 1 | 0x40 | 0x41 | 0x50 | 0x51 | 0xa0 | 0xa1 | 0xe1 | 0xf1
        ),
        0x95 => i.src == 0 && i.dst == 0 && i.off == 0 && i.imm == 0,
        0x85 => i.dst == 0 && i.off == 0 && (i.src == 1 || (i.src == 0 && i.imm >= 0)),
        0x05 | 0x06 => i.dst == 0 && i.src == 0 && (if c == 5 { i.imm == 0 } else { i.off == 0 }),
        0xd4 | 0xdc | 0xd7 => i.src == 0 && i.off == 0 && matches!(i.imm, 16 | 32 | 64),
        _ => match c {
            4 | 7 => {
                operand
                    && match k {
                        3 | 9 => i.off == 0 || i.off == 1,
                        8 => !x && i.off == 0 && i.imm == 0,
                        11 => {
                            i.off == 0
                                || (x && (i.off == 8 || i.off == 16 || (c == 7 && i.off == 32)))
                        }
                        0..=2 | 4..=7 | 10 | 12 => i.off == 0,
                        _ => false,
                    }
            }
            5 | 6 => operand && matches!(k,1..=7|10..=13),
            _ => false,
        },
    }
}

fn target(i: &Insn, pc: usize) -> i64 {
    let delta = if i.op == 6 || i.op == 0x85 {
        i.imm as i64
    } else {
        i.off as i64
    };
    pc as i64 + 1 + delta
}

pub fn target_ok(t: i64, n: usize) -> bool {
    t >= 0 && t < n as i64
}

fn valid_at(b: &[u8], pc: usize, n: usize) -> bool {
    let i = decode(b, pc);
    if !valid(&i) {
        return false;
    }
    if i.op == 24 {
        if pc + 2 >= n {
            return false;
        }
        let hi = decode(b, pc + 1);
        return hi.op == 0 && hi.dst == 0 && hi.src == 0 && hi.off == 0;
    }
    let c = i.op & 7;
    if (c == 5 || c == 6) && i.op != 0x95 && !(i.op == 0x85 && i.src == 0) {
        let t = target(&i, pc);
        if !target_ok(t, n) || b[t as usize * 8] == 0 {
            return false;
        }
    }
    pc + 1 < n || i.op == 0x95 || i.op == 5 || i.op == 6
}

pub fn valid_prog(b: &[u8]) -> bool {
    let n = b.len() / 8;
    let mut ok = b.len() & 7 == 0 && n > 0 && n <= 1_000_000;
    let mut pc = 0;
    while pc < n && ok {
        ok = valid_at(b, pc, n);
        pc += if b[pc * 8] == 24 { 2 } else { 1 };
    }
    ok
}

// Operand references are indices into the instruction stream.
type V = usize;
pub enum Ir {
    Label(usize),
    Jump(usize),
    Branch(V, usize, usize),
    Exit(V),
    Read(u8),
    Write(u8, V),
    Const(u8, i64),
    Bin(&'static str, u8, V, V),
    Imm(&'static str, u8, V, i64),
    Select(u8, V, V, V),
    Cast(&'static str, u8, V, u8),
    Swap(u8, V),
    Address(V, i16),
    Load(u8, V),
    Store(u8, V, V),
    Atomic(&'static str, u8, V, V, V),
    Local(usize),
    Helper(u32),
    Slot(u32),
}
use Ir::*;

fn put(out: &mut Vec<Ir>, op: Ir) -> V {
    let v = out.len();
    out.push(op);
    v
}
fn narrow(out: &mut Vec<Ir>, v: V, w: u8) -> V {
    if w == 64 {
        v
    } else {
        put(out, Cast("trunc", 64, v, w))
    }
}
fn write(out: &mut Vec<Ir>, r: u8, v: V, w: u8, signed: bool) {
    let value = if w == 64 {
        v
    } else if signed {
        put(out, Cast("sext", w, v, 64))
    } else {
        put(out, Cast("zext", w, v, 64))
    };
    out.push(Write(r, value));
}

fn division(out: &mut Vec<Ir>, a: V, b: V, w: u8, signed: bool, rem: bool) -> V {
    let z = put(out, Imm("icmp eq", w, b, 0));
    let guard = if signed {
        let min = if w == 32 { -2147483648 } else { i64::MIN };
        let lo = put(out, Imm("icmp eq", w, a, min));
        let neg = put(out, Imm("icmp eq", w, b, -1));
        let overflow = put(out, Bin("and", 1, lo, neg));
        put(out, Bin("or", 1, z, overflow))
    } else {
        z
    };
    let unit = put(out, Const(w, 1));
    let safe = put(out, Select(w, guard, unit, b));
    let op = match (signed, rem) {
        (false, false) => "udiv",
        (false, true) => "urem",
        (true, false) => "sdiv",
        (true, true) => "srem",
    };
    let q = put(out, Bin(op, w, a, safe));
    let fallback = if rem { a } else { put(out, Const(w, 0)) };
    put(out, Select(w, z, fallback, q))
}

fn alu(out: &mut Vec<Ir>, i: &Insn, l: V, r: V, w: u8) {
    let k = i.op >> 4;
    if k == 13 {
        let width = i.imm as u8;
        let v = narrow(out, l, width);
        let val = if i.op == 0xd4 {
            v
        } else {
            put(out, Swap(width, v))
        };
        write(out, i.dst, val, width, false);
        return;
    }
    let a = narrow(out, l, w);
    let b = narrow(out, r, w);
    let v = match k {
        3 | 9 => division(out, a, b, w, i.off == 1, k == 9),
        6 | 7 | 12 => {
            let mask = put(out, Imm("and", w, b, (w - 1) as i64));
            let op = if k == 6 {
                "shl"
            } else if k == 7 {
                "lshr"
            } else {
                "ashr"
            };
            put(out, Bin(op, w, a, mask))
        }
        8 => {
            let zero = put(out, Const(w, 0));
            put(out, Bin("sub", w, zero, a))
        }
        11 => {
            if i.off == 0 {
                b
            } else {
                let v = put(out, Cast("trunc", w, b, i.off as u8));
                put(out, Cast("sext", i.off as u8, v, w))
            }
        }
        _ => {
            let op = match k {
                0 => "add",
                1 => "sub",
                2 => "mul",
                4 => "or",
                5 => "and",
                _ => "xor",
            };
            put(out, Bin(op, w, a, b))
        }
    };
    write(out, i.dst, v, w, false);
}

fn memory(out: &mut Vec<Ir>, i: &Insn, l: V, r: V) {
    let w = match i.op & 24 {
        0 => 32,
        8 => 16,
        16 => 8,
        _ => 64,
    };
    let c = i.op & 7;
    let addr = put(out, Address(if c == 1 { r } else { l }, i.off));
    if c == 1 {
        let v = put(out, Load(w, addr));
        write(out, i.dst, v, w, i.op & 128 != 0);
    } else {
        let v = narrow(out, r, w);
        if i.op & 0xe0 == 0xc0 {
            let op = match i.imm >> 4 {
                0 => "add",
                4 => "or",
                5 => "and",
                10 => "xor",
                14 => "xchg",
                _ => "cmpxchg",
            };
            let old = put(out, Read(0));
            let cmp = narrow(out, old, w);
            let result = put(out, Atomic(op, w, addr, v, cmp));
            if i.imm & 1 != 0 {
                write(out, if i.imm == 0xf1 { 0 } else { i.src }, result, w, false);
            }
        } else {
            out.push(Store(w, addr, v));
        }
    }
}

fn branch(out: &mut Vec<Ir>, i: &Insn, l: V, r: V, w: u8, pc: usize) {
    let k = i.op >> 4;
    let a = narrow(out, l, w);
    let b = narrow(out, r, w);
    let pred = if k == 4 {
        let v = put(out, Bin("and", w, a, b));
        put(out, Imm("icmp ne", w, v, 0))
    } else {
        let op = match k {
            1 => "icmp eq",
            2 => "icmp ugt",
            3 => "icmp uge",
            5 => "icmp ne",
            6 => "icmp sgt",
            7 => "icmp sge",
            10 => "icmp ult",
            11 => "icmp ule",
            12 => "icmp slt",
            _ => "icmp sle",
        };
        put(out, Bin(op, w, a, b))
    };
    out.push(Branch(pred, target(i, pc) as usize, pc + 1));
}

pub struct Module {
    pub ops: Vec<Ir>,
    pub helpers: u32,
    pub slots: Vec<usize>,
}

pub fn emit_llvm_ir(b: &[u8]) -> Option<Module> {
    if !valid_prog(b) {
        return None;
    }
    let mut out = Vec::new();
    let mut slots = Vec::new();
    let mut helpers = 0;
    let mut pc = 0;
    while pc < b.len() / 8 {
        let i = decode(b, pc);
        out.push(Label(pc));
        let c = i.op & 7;
        let w = if c == 4 || c == 6 { 32 } else { 64 };
        let mut next = true;
        match i.op {
            0x18 => {
                let v = if i.src == 0 {
                    let hi = decode(b, pc + 1);
                    put(
                        &mut out,
                        Const(64, ((hi.imm as i64) << 32) | (i.imm as u32 as i64)),
                    )
                } else {
                    let slot = slots.len() as u32;
                    slots.push(pc);
                    put(&mut out, Slot(slot))
                };
                out.push(Write(i.dst, v));
                pc += 1;
            }
            0x95 => {
                let r = put(&mut out, Read(0));
                out.push(Exit(r));
                next = false;
            }
            5 | 6 => {
                out.push(Jump(target(&i, pc) as usize));
                next = false;
            }
            0x85 => {
                let v = if i.src == 1 {
                    put(&mut out, Local(target(&i, pc) as usize))
                } else {
                    let id = i.imm as u32;
                    if helpers <= id {
                        helpers = id + 1;
                    }
                    put(&mut out, Helper(id))
                };
                out.push(Write(0, v));
            }
            _ => {
                let l = put(&mut out, Read(i.dst));
                let r = if c == 1 || c == 3 || (c != 2 && i.op & 8 != 0) {
                    put(&mut out, Read(i.src))
                } else {
                    put(&mut out, Const(64, i.imm as i64))
                };
                match c {
                    4 | 7 => alu(&mut out, &i, l, r, w),
                    5 | 6 => {
                        branch(&mut out, &i, l, r, w, pc);
                        next = false;
                    }
                    _ => memory(&mut out, &i, l, r),
                }
            }
        }
        pc += 1;
        if next {
            out.push(Jump(pc));
        }
    }
    Some(Module {
        ops: out,
        helpers,
        slots,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn boundaries() {
        let mut b = [0u8; 32];
        b[0] = 5;
        b[8] = 24;
        b[24] = 0x95;
        assert!(emit_llvm_ir(&b).is_some());
        b[2] = 1;
        assert!(!valid_prog(&b));
        b[0] = 0x85;
        b[1] = 16;
        b[2] = 0;
        b[4] = 1;
        assert!(!valid_prog(&b));
        assert!(!valid_prog(&b[8..16]));
        b[9] = 10;
        assert!(!valid_prog(&b[8..]));
        b[8] = 0xdb;
        b[9] = 0xa1;
        b[12] = 0xe1;
        assert!(!valid_prog(&b[8..16]) && !registers(1, 10, false, true));
    }
}
