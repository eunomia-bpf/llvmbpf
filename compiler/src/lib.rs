#![deny(unsafe_op_in_unsafe_fn)]
extern crate alloc;

pub mod ir_emit;
pub mod pipeline;

#[cfg(not(charon))]
mod object;
#[cfg(not(charon))]
mod sys;
#[cfg(not(charon))]
pub use sys::{
    compile_aot, compile_aot_object, emit_llvm_ir, emit_llvm_ir_with_options, llvmbpf_compile_aot,
    llvmbpf_compiler_free, llvmbpf_emit_llvm_ir, llvmbpf_emit_with_options, Buffer, COptions,
    Options, ARCH_RISCV64,
};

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

fn stack_bounds(off: i16, size: i32) -> bool {
    off as i32 >= -512 && off as i32 + size <= 0
}

// Only direct frame-pointer accesses belong to this allocation. Aliases and
// other memory bases require the embedding verifier's pointer analysis.
fn stack_access_ok(i: &Insn) -> bool {
    let (base, size) = match i.op {
        0x71 | 0x91 => (i.src, 1),
        0x69 | 0x89 => (i.src, 2),
        0x61 | 0x81 => (i.src, 4),
        0x79 => (i.src, 8),
        0x72 | 0x73 => (i.dst, 1),
        0x6a | 0x6b => (i.dst, 2),
        0x62 | 0x63 | 0xc3 => (i.dst, 4),
        0x7a | 0x7b | 0xdb => (i.dst, 8),
        _ => return true,
    };
    base != 10 || stack_bounds(i.off, size)
}

fn valid_at(b: &[u8], pc: usize, n: usize) -> bool {
    let i = decode(b, pc);
    if !valid(&i) {
        return false;
    }
    if !stack_access_ok(&i) {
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

#[derive(Clone)]
pub enum Arg {
    Reg(u8),
    Imm(i32),
}
#[derive(Clone)]
pub enum Alu {
    Add,
    Sub,
    Mul,
    Div(bool, bool),
    Or,
    And,
    Lsh,
    Rsh,
    Neg,
    Xor,
    Mov,
    Sx(u8),
    Arsh,
}
#[derive(Clone)]
pub enum Pred {
    Eq,
    Ne,
    Ugt,
    Uge,
    Ult,
    Ule,
    Sgt,
    Sge,
    Slt,
    Sle,
    Set,
}
#[derive(Clone)]
pub enum Rmw {
    Add,
    Or,
    And,
    Xor,
    Xchg,
    Cmp,
}
#[derive(Clone)]
pub enum Bpf {
    Arithmetic(bool, Alu, u8, Arg),
    Endian(u8, u8, bool),
    Branch(bool, Pred, u8, Arg, usize),
    Jump(usize),
    Load(u8, u8, i16, u8, bool),
    Store(u8, i16, u8, Arg),
    Atomic(u8, i16, bool, u8, Rmw, bool),
    Immediate(u8, i64),
    Slot(u8, u32),
    Helper(u32),
    Local(usize),
    Exit,
}
fn instruction(b: &[u8], pc: usize, slot: u32) -> Bpf {
    use Bpf::*;
    let i = decode(b, pc);
    let c = i.op & 7;
    let d = i.dst;
    let s = i.src;
    let k = i.op >> 4;
    let w = match i.op & 24 {
        0 => 32,
        8 => 16,
        16 => 8,
        _ => 64,
    };
    let x = if c == 1 || c == 3 || (c != 2 && i.op & 8 != 0) {
        Arg::Reg(s)
    } else {
        Arg::Imm(i.imm)
    };
    match i.op {
        0x18 => {
            if s == 0 {
                let hi = decode(b, pc + 1);
                Immediate(d, ((hi.imm as i64) << 32) | (i.imm as u32 as i64))
            } else {
                Slot(d, slot)
            }
        }
        0x95 => Exit,
        5 | 6 => Jump(target(&i, pc) as usize),
        0x85 => {
            if s == 1 {
                Local(target(&i, pc) as usize)
            } else {
                Helper(i.imm as u32)
            }
        }
        0xd4 | 0xdc | 0xd7 => Endian(d, i.imm as u8, i.op != 0xd4),
        0xc3 | 0xdb => {
            let op = match i.imm >> 4 {
                0 => Rmw::Add,
                4 => Rmw::Or,
                5 => Rmw::And,
                10 => Rmw::Xor,
                14 => Rmw::Xchg,
                _ => Rmw::Cmp,
            };
            Atomic(d, i.off, w == 64, s, op, i.imm & 1 != 0)
        }
        _ => match c {
            1 => Load(d, s, i.off, w, i.op & 128 != 0),
            2 | 3 => Store(d, i.off, w, x),
            4 | 7 => {
                let op = match k {
                    0 => Alu::Add,
                    1 => Alu::Sub,
                    2 => Alu::Mul,
                    3 | 9 => Alu::Div(i.off == 1, k == 9),
                    4 => Alu::Or,
                    5 => Alu::And,
                    6 => Alu::Lsh,
                    7 => Alu::Rsh,
                    8 => Alu::Neg,
                    10 => Alu::Xor,
                    11 => {
                        if i.off == 0 {
                            Alu::Mov
                        } else {
                            Alu::Sx(i.off as u8)
                        }
                    }
                    _ => Alu::Arsh,
                };
                Arithmetic(c == 7, op, d, x)
            }
            _ => {
                let pred = match k {
                    1 => Pred::Eq,
                    2 => Pred::Ugt,
                    3 => Pred::Uge,
                    4 => Pred::Set,
                    5 => Pred::Ne,
                    6 => Pred::Sgt,
                    7 => Pred::Sge,
                    10 => Pred::Ult,
                    11 => Pred::Ule,
                    12 => Pred::Slt,
                    _ => Pred::Sle,
                };
                Branch(c == 5, pred, d, x, target(&i, pc) as usize)
            }
        },
    }
}

// Temporaries are local to a single labelled block.
pub enum V {
    X,
    Y,
    R,
    A,
    B,
    C,
    D,
    E,
    F,
    G,
    H,
    Q,
    Z,
    Zero,
    One,
    Minus,
    Min32,
    Min64,
    Mask32,
    Mask64,
}
pub enum Bin {
    Add,
    Sub,
    Mul,
    And,
    Or,
    Xor,
    Shl,
    Lshr,
    Ashr,
    Udiv,
    Urem,
    Sdiv,
    Srem,
}
pub enum IrOp {
    Skip,
    Read(V, Arg),
    Constant(i64),
    Write(u8, V),
    Binary(V, Bin, u8, V, V),
    Compare(V, Pred, u8, V, V),
    Select(V, u8, V, V, V),
    Trunc(V, u8, V, u8),
    Extend(V, bool, u8, V, u8),
    Swap(u8, V),
    Offset(i16),
    Pointer,
    LoadMem(u8),
    StoreMem(u8, V),
    AlignedMask(u8),
    Guard(V, u8),
    Label(u8),
    AtomicRmw(Rmw, u8, V),
    CmpXchg(u8, V, V),
    Extract(u8),
    EnvPresent,
    Field(V, u8),
    Count,
    Table,
    Bound(u32),
    Present(V, V),
    Element(u32),
    Lookup(bool),
    Argument(u8),
    Invoke,
    Call(usize),
    Return(V),
    JumpTo(usize),
    Next(u8),
    BranchIf(V, usize),
}
pub enum IrPlan {
    Short([IrOp; 3]),
    Calc([IrOp; 4], [IrOp; 8], [IrOp; 4]),
    Block([IrOp; 12]),
    Lookup([IrOp; 13], [IrOp; 12]),
}
use IrOp::*;
use V::*;

fn inputs(wide: bool, d: u8, x: Arg) -> [IrOp; 4] {
    if wide {
        [Read(A, Arg::Reg(d)), Read(B, x), Skip, Skip]
    } else {
        [
            Read(X, Arg::Reg(d)),
            Read(Y, x),
            Trunc(A, 64, X, 32),
            Trunc(B, 64, Y, 32),
        ]
    }
}
fn result(d: u8, w: u8, v: V, sign: bool, step: u8) -> [IrOp; 4] {
    if w == 64 {
        [Skip, Write(d, v), Next(step), Skip]
    } else {
        [Extend(Z, sign, w, v, 64), Write(d, Z), Next(step), Skip]
    }
}
fn calculation(op: Alu, w: u8) -> [IrOp; 8] {
    use Bin::*;
    let mask = if w == 64 { Mask64 } else { Mask32 };
    let last = match op {
        Alu::Div(s, r) => {
            let div = match (s, r) {
                (false, false) => Udiv,
                (false, true) => Urem,
                (true, false) => Sdiv,
                (true, true) => Srem,
            };
            let min = if w == 64 { Min64 } else { Min32 };
            return [
                Compare(C, Pred::Eq, w, B, Zero),
                if s {
                    Compare(D, Pred::Eq, w, A, min)
                } else {
                    Skip
                },
                if s {
                    Compare(E, Pred::Eq, w, B, Minus)
                } else {
                    Skip
                },
                if s { Binary(F, And, 1, D, E) } else { Skip },
                if s { Binary(G, Or, 1, C, F) } else { Skip },
                Select(H, w, if s { G } else { C }, One, B),
                Binary(R, div, w, A, H),
                Select(Q, w, C, if r { A } else { Zero }, R),
            ];
        }
        Alu::Lsh => Binary(Q, Shl, w, A, C),
        Alu::Rsh => Binary(Q, Lshr, w, A, C),
        Alu::Arsh => Binary(Q, Ashr, w, A, C),
        Alu::Sx(n) => {
            return [
                Trunc(C, w, B, n),
                Extend(Q, true, n, C, w),
                Skip,
                Skip,
                Skip,
                Skip,
                Skip,
                Skip,
            ]
        }
        Alu::Add => Binary(Q, Add, w, A, B),
        Alu::Sub => Binary(Q, Sub, w, A, B),
        Alu::Mul => Binary(Q, Mul, w, A, B),
        Alu::Or => Binary(Q, Or, w, A, B),
        Alu::And => Binary(Q, And, w, A, B),
        Alu::Neg => Binary(Q, Sub, w, Zero, A),
        Alu::Xor => Binary(Q, Xor, w, A, B),
        Alu::Mov => Binary(Q, Add, w, Zero, B),
    };
    let first = match last {
        Binary(_, Shl | Lshr | Ashr, _, _, _) => Binary(C, And, w, B, mask),
        _ => Skip,
    };
    [first, last, Skip, Skip, Skip, Skip, Skip, Skip]
}
fn table(helper: bool, k: u32) -> [IrOp; 13] {
    [
        EnvPresent,
        Guard(A, 0),
        Label(0),
        Field(B, if helper { 1 } else { 2 }),
        Count,
        Field(D, if helper { 0 } else { 3 }),
        Table,
        Bound(k),
        Present(G, E),
        Binary(H, Bin::And, 1, F, G),
        Guard(H, 1),
        Label(1),
        Element(k),
    ]
}
pub fn lower_insn(i: Bpf) -> IrPlan {
    use Bpf::*;
    use IrPlan::{Block, Calc, Short};
    match i {
        Arithmetic(wide, op, d, x) => {
            let w = if wide { 64 } else { 32 };
            Calc(
                inputs(wide, d, x),
                calculation(op, w),
                result(d, w, Q, false, 1),
            )
        }
        Endian(d, w, swap) => {
            let a = if w == 64 {
                Read(A, Arg::Reg(d))
            } else {
                Read(X, Arg::Reg(d))
            };
            Calc(
                [
                    a,
                    if w == 64 { Skip } else { Trunc(A, 64, X, w) },
                    Skip,
                    Skip,
                ],
                [
                    if swap { Swap(w, A) } else { Skip },
                    Skip,
                    Skip,
                    Skip,
                    Skip,
                    Skip,
                    Skip,
                    Skip,
                ],
                result(d, w, if swap { Q } else { A }, false, 1),
            )
        }
        Branch(wide, p, d, x, t) => {
            let w = if wide { 64 } else { 32 };
            let (a, b) = match p {
                Pred::Set => (
                    Binary(C, Bin::And, w, A, B),
                    Compare(Q, Pred::Ne, w, C, Zero),
                ),
                _ => (Skip, Compare(Q, p, w, A, B)),
            };
            Calc(
                inputs(wide, d, x),
                [a, b, Skip, Skip, Skip, Skip, Skip, Skip],
                [BranchIf(Q, t), Skip, Skip, Skip],
            )
        }
        Jump(t) => Short([JumpTo(t), Skip, Skip]),
        Exit => Short([Read(A, Arg::Reg(0)), Return(A), Skip]),
        Immediate(d, x) => Short([Constant(x), Write(d, A), Next(2)]),
        Load(d, s, k, w, sign) => Calc(
            [Read(X, Arg::Reg(s)), Offset(k), Pointer, LoadMem(w)],
            [Skip, Skip, Skip, Skip, Skip, Skip, Skip, Skip],
            result(d, w, Q, sign, 1),
        ),
        Store(d, k, w, x) => Block([
            Read(X, Arg::Reg(d)),
            Offset(k),
            Pointer,
            Read(Y, x),
            if w == 64 { Skip } else { Trunc(B, 64, Y, w) },
            StoreMem(w, if w == 64 { Y } else { B }),
            Next(1),
            Skip,
            Skip,
            Skip,
            Skip,
            Skip,
        ]),
        Atomic(d, k, wide, s, op, fetch) => {
            let w = if wide { 64 } else { 32 };
            let v = if wide { Y } else { B };
            let (rmw, extract, r) = match op {
                Rmw::Cmp => (CmpXchg(w, v, if wide { C } else { D }), Extract(w), 0),
                _ => (AtomicRmw(op, w, v), Skip, s),
            };
            Calc(
                [Read(X, Arg::Reg(d)), Offset(k), Pointer, AlignedMask(w)],
                [
                    Compare(F, Pred::Eq, 64, E, Zero),
                    Guard(F, 0),
                    Label(0),
                    Read(Y, Arg::Reg(s)),
                    if wide { Skip } else { Trunc(B, 64, Y, w) },
                    Read(C, Arg::Reg(0)),
                    if wide { Skip } else { Trunc(D, 64, C, w) },
                    rmw,
                ],
                [
                    extract,
                    if fetch && !wide {
                        Extend(Z, false, 32, Q, 64)
                    } else {
                        Skip
                    },
                    if fetch {
                        Write(r, if wide { Q } else { Z })
                    } else {
                        Skip
                    },
                    Next(1),
                ],
            )
        }
        Local(t) => Block([
            Argument(1),
            Argument(2),
            Argument(3),
            Argument(4),
            Argument(5),
            Argument(6),
            Argument(7),
            Argument(8),
            Argument(9),
            Call(t),
            Write(0, Q),
            Next(1),
        ]),
        Slot(d, k) => IrPlan::Lookup(
            table(false, k),
            [
                Lookup(false),
                Write(d, Q),
                Next(2),
                Skip,
                Skip,
                Skip,
                Skip,
                Skip,
                Skip,
                Skip,
                Skip,
                Skip,
            ],
        ),
        Helper(k) => IrPlan::Lookup(
            table(true, k),
            [
                Lookup(true),
                Present(Y, X),
                Guard(Y, 2),
                Label(2),
                Argument(1),
                Argument(2),
                Argument(3),
                Argument(4),
                Argument(5),
                Invoke,
                Write(0, Q),
                Next(1),
            ],
        ),
    }
}
pub struct Module {
    pub ops: Vec<(usize, Bpf)>,
    pub helpers: u32,
    pub slots: Vec<usize>,
}
pub fn decode_program(b: &[u8]) -> Option<Module> {
    if !valid_prog(b) {
        return None;
    }
    let mut ops = Vec::new();
    let mut slots = Vec::new();
    let mut helpers = 0;
    let mut pc = 0;
    while pc < b.len() / 8 {
        let i = instruction(b, pc, slots.len() as u32);
        let step = match i {
            Bpf::Immediate(..) => 2,
            Bpf::Slot(..) => {
                slots.push(pc);
                2
            }
            Bpf::Helper(id) => {
                if helpers <= id {
                    helpers = id + 1;
                }
                1
            }
            _ => 1,
        };
        ops.push((pc, i));
        pc += step;
    }
    Some(Module {
        ops,
        helpers,
        slots,
    })
}
