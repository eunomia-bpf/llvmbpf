#![forbid(unsafe_code)]
use crate::{lower_insn, Arg, Bin, Bpf, IrOp, IrPlan, Module, Pred, Rmw, V};
use alloc::vec::Vec;

pub trait IrHost {
    fn helper_name(&mut self, id: u32) -> Option<Vec<u8>>;
    fn resolve_lddw(&mut self, src: u8, id: u32) -> Option<u64>;
}

#[derive(Clone, Copy)]
pub struct EmitConfig {
    pub standalone: bool,
    pub context_only: bool,
    pub symbolic_constants: bool,
    pub object: bool,
}

fn is_ascii_alpha(b: u8) -> bool {
    matches!(b, 97..=122 | 65..=90)
}

fn is_ascii_digit(b: u8) -> bool {
    matches!(b, 48..=57)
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

fn bytes_starts_with(a: &[u8], prefix: &[u8]) -> bool {
    if a.len() < prefix.len() {
        return false;
    }
    let mut i = 0;
    let mut eq = true;
    while eq && i < prefix.len() {
        if a[i] != prefix[i] {
            eq = false;
        }
        i += 1;
    }
    eq
}

fn bytes_lt(a: &[u8], b: &[u8]) -> bool {
    let n = if a.len() < b.len() { a.len() } else { b.len() };
    let mut i = 0;
    let mut decided = false;
    let mut lt = false;
    while !decided && i < n {
        if a[i] != b[i] {
            lt = a[i] < b[i];
            decided = true;
        }
        i += 1;
    }
    if decided {
        lt
    } else {
        a.len() < b.len()
    }
}

pub fn symbol_valid(name: &[u8]) -> bool {
    if name.is_empty() {
        return false;
    }
    let b0 = name[0];
    if !is_ascii_alpha(b0) && b0 != b'_' {
        return false;
    }
    let mut i = 1;
    let mut ok = true;
    while ok && i < name.len() {
        let b = name[i];
        if !is_ascii_alpha(b) && !is_ascii_digit(b) && b != b'_' {
            ok = false;
        }
        i += 1;
    }
    if !ok {
        return false;
    }
    if bytes_starts_with(name, b"__llvmbpf_pseudo_") {
        return false;
    }
    !bytes_eq(name, b"__lddw_helper_map_val")
}

fn push_bytes(out: &mut Vec<u8>, s: &[u8]) {
    let mut i = 0;
    while i < s.len() {
        out.push(s[i]);
        i += 1;
    }
}

fn push_u64(out: &mut Vec<u8>, mut v: u64) {
    let mut buf = [0u8; 20];
    let mut n = 0usize;
    if v == 0 {
        out.push(b'0');
        return;
    }
    while v > 0 && n < 20 {
        buf[n] = b'0' + (v % 10) as u8;
        v /= 10;
        n += 1;
    }
    while n > 0 {
        n -= 1;
        out.push(buf[n]);
    }
}

fn push_i64(out: &mut Vec<u8>, v: i64) {
    if v < 0 {
        out.push(b'-');
        push_u64(out, v.wrapping_neg() as u64);
    } else {
        push_u64(out, v as u64);
    }
}

fn hex_char(n: u8) -> u8 {
    let d = n & 0xf;
    if d < 10 {
        b'0' + d
    } else {
        b'a' + (d - 10)
    }
}

fn push_hex_u32(out: &mut Vec<u8>, v: u32) {
    let mut step = 0u32;
    while step < 8 {
        let shift = 28 - step * 4;
        out.push(hex_char(((v >> shift) & 0xf) as u8));
        step += 1;
    }
}

fn push_dec4_u32(out: &mut Vec<u8>, v: u32) {
    if v < 1000 {
        out.push(b'0');
    }
    if v < 100 {
        out.push(b'0');
    }
    if v < 10 {
        out.push(b'0');
    }
    push_u64(out, v as u64);
}

fn sift_down_usize(list: &mut [usize], mut root: usize, end: usize) {
    let mut done = false;
    while !done {
        let left = root.saturating_mul(2).saturating_add(1);
        if left >= end {
            done = true;
        } else {
            let right = left.saturating_add(1);
            let mut largest = root;
            if list[largest] < list[left] {
                largest = left;
            }
            if right < end && list[largest] < list[right] {
                largest = right;
            }
            if largest == root {
                done = true;
            } else {
                list.swap(root, largest);
                root = largest;
            }
        }
    }
}

pub fn sort_dedup_usize(list: &mut Vec<usize>) {
    let n = list.len();
    if n <= 1 {
        return;
    }
    let mut start = n / 2;
    while start > 0 {
        start -= 1;
        sift_down_usize(list.as_mut_slice(), start, n);
    }
    let mut end = n;
    while end > 1 {
        end -= 1;
        list.as_mut_slice().swap(0, end);
        sift_down_usize(list.as_mut_slice(), 0, end);
    }
    let mut write = 1usize;
    let mut read = 1usize;
    while read < n {
        if list[read] != list[write - 1] {
            if write != read {
                list.as_mut_slice().swap(write, read);
            }
            write += 1;
        }
        read += 1;
    }
    while list.len() > write {
        let _ = list.pop();
    }
}

fn sift_down_decl(list: &mut [Vec<u8>], mut root: usize, end: usize) {
    let mut done = false;
    while !done {
        let left = root.saturating_mul(2).saturating_add(1);
        if left >= end {
            done = true;
        } else {
            let right = left.saturating_add(1);
            let mut largest = root;
            if bytes_lt(&list[largest], &list[left]) {
                largest = left;
            }
            if right < end && bytes_lt(&list[largest], &list[right]) {
                largest = right;
            }
            if largest == root {
                done = true;
            } else {
                list.swap(root, largest);
                root = largest;
            }
        }
    }
}

pub fn sort_dedup_decls(list: &mut Vec<Vec<u8>>) {
    let n = list.len();
    if n <= 1 {
        return;
    }
    let mut start = n / 2;
    while start > 0 {
        start -= 1;
        sift_down_decl(list.as_mut_slice(), start, n);
    }
    let mut end = n;
    while end > 1 {
        end -= 1;
        list.as_mut_slice().swap(0, end);
        sift_down_decl(list.as_mut_slice(), 0, end);
    }
    let mut write = 1usize;
    let mut read = 1usize;
    while read < n {
        if !bytes_eq(&list[read], &list[write - 1]) {
            if write != read {
                list.as_mut_slice().swap(write, read);
            }
            write += 1;
        }
        read += 1;
    }
    while list.len() > write {
        let _ = list.pop();
    }
}

fn push_bin_name(out: &mut Vec<u8>, op: &Bin) {
    match op {
        Bin::Add => push_bytes(out, b"add"),
        Bin::Sub => push_bytes(out, b"sub"),
        Bin::Mul => push_bytes(out, b"mul"),
        Bin::And => push_bytes(out, b"and"),
        Bin::Or => push_bytes(out, b"or"),
        Bin::Xor => push_bytes(out, b"xor"),
        Bin::Shl => push_bytes(out, b"shl"),
        Bin::Lshr => push_bytes(out, b"lshr"),
        Bin::Ashr => push_bytes(out, b"ashr"),
        Bin::Udiv => push_bytes(out, b"udiv"),
        Bin::Urem => push_bytes(out, b"urem"),
        Bin::Sdiv => push_bytes(out, b"sdiv"),
        Bin::Srem => push_bytes(out, b"srem"),
    }
}

fn push_pred_name(out: &mut Vec<u8>, p: &Pred) {
    match p {
        Pred::Eq => push_bytes(out, b"eq"),
        Pred::Ne => push_bytes(out, b"ne"),
        Pred::Ugt => push_bytes(out, b"ugt"),
        Pred::Uge => push_bytes(out, b"uge"),
        Pred::Ult => push_bytes(out, b"ult"),
        Pred::Ule => push_bytes(out, b"ule"),
        Pred::Sgt => push_bytes(out, b"sgt"),
        Pred::Sge => push_bytes(out, b"sge"),
        Pred::Slt => push_bytes(out, b"slt"),
        Pred::Sle => push_bytes(out, b"sle"),
        Pred::Set => push_bytes(out, b"set"),
    }
}

fn push_rmw_name(out: &mut Vec<u8>, op: &Rmw) {
    match op {
        Rmw::Add => push_bytes(out, b"add"),
        Rmw::Or => push_bytes(out, b"or"),
        Rmw::And => push_bytes(out, b"and"),
        Rmw::Xor => push_bytes(out, b"xor"),
        Rmw::Xchg => push_bytes(out, b"xchg"),
        Rmw::Cmp => push_bytes(out, b"cmp"),
    }
}

fn push_val(out: &mut Vec<u8>, pc: usize, x: &V) {
    match x {
        V::Zero => push_bytes(out, b"0"),
        V::One => push_bytes(out, b"1"),
        V::Minus => push_bytes(out, b"-1"),
        V::Min32 => push_i64(out, i32::MIN as i64),
        V::Min64 => push_i64(out, i64::MIN),
        V::Mask32 => push_bytes(out, b"31"),
        V::Mask64 => push_bytes(out, b"63"),
        _ => {
            push_bytes(out, b"%v");
            push_u64(out, pc as u64);
            match x {
                V::X => push_bytes(out, b"_x"),
                V::Y => push_bytes(out, b"_y"),
                V::R => push_bytes(out, b"_r"),
                V::A => push_bytes(out, b"_a"),
                V::B => push_bytes(out, b"_b"),
                V::C => push_bytes(out, b"_c"),
                V::D => push_bytes(out, b"_d"),
                V::E => push_bytes(out, b"_e"),
                V::F => push_bytes(out, b"_f"),
                V::G => push_bytes(out, b"_g"),
                V::H => push_bytes(out, b"_h"),
                V::Q => push_bytes(out, b"_q"),
                V::Z => push_bytes(out, b"_z"),
                _ => push_bytes(out, b"_x"),
            }
        }
    }
}

fn emit_ops(
    out: &mut Vec<u8>,
    ops: &[IrOp],
    start_idx: usize,
    pc: usize,
    callee: &[u8],
    args: &mut Vec<u8>,
) {
    let mut k = start_idx;
    while k < ops.len() {
        match &ops[k] {
            IrOp::Skip => {}
            IrOp::Constant(x) => {
                push_bytes(out, b"%v");
                push_u64(out, pc as u64);
                push_bytes(out, b"_a = add i64 0, ");
                push_i64(out, *x);
                out.push(b'\n');
            }
            IrOp::Read(t, Arg::Reg(r)) => {
                push_val(out, pc, t);
                push_bytes(out, b" = load i64, ptr %r");
                push_u64(out, *r as u64);
                out.push(b'\n');
            }
            IrOp::Read(t, Arg::Imm(i)) => {
                push_val(out, pc, t);
                push_bytes(out, b" = add i64 0, ");
                push_i64(out, *i as i64);
                out.push(b'\n');
            }
            IrOp::Write(r, a) => {
                push_bytes(out, b"store i64 ");
                push_val(out, pc, a);
                push_bytes(out, b", ptr %r");
                push_u64(out, *r as u64);
                out.push(b'\n');
            }
            IrOp::Binary(t, op, w, a, b) => {
                push_val(out, pc, t);
                push_bytes(out, b" = ");
                push_bin_name(out, op);
                push_bytes(out, b" i");
                push_u64(out, *w as u64);
                out.push(b' ');
                push_val(out, pc, a);
                push_bytes(out, b", ");
                push_val(out, pc, b);
                out.push(b'\n');
            }
            IrOp::Compare(t, p, w, a, b) => {
                push_val(out, pc, t);
                push_bytes(out, b" = icmp ");
                push_pred_name(out, p);
                push_bytes(out, b" i");
                push_u64(out, *w as u64);
                out.push(b' ');
                push_val(out, pc, a);
                push_bytes(out, b", ");
                push_val(out, pc, b);
                out.push(b'\n');
            }
            IrOp::Select(t, w, c, a, b) => {
                push_val(out, pc, t);
                push_bytes(out, b" = select i1 ");
                push_val(out, pc, c);
                push_bytes(out, b", i");
                push_u64(out, *w as u64);
                out.push(b' ');
                push_val(out, pc, a);
                push_bytes(out, b", i");
                push_u64(out, *w as u64);
                out.push(b' ');
                push_val(out, pc, b);
                out.push(b'\n');
            }
            IrOp::Trunc(t, w, a, n) => {
                push_val(out, pc, t);
                push_bytes(out, b" = trunc i");
                push_u64(out, *w as u64);
                out.push(b' ');
                push_val(out, pc, a);
                push_bytes(out, b" to i");
                push_u64(out, *n as u64);
                out.push(b'\n');
            }
            IrOp::Extend(t, sign, w, a, n) => {
                push_val(out, pc, t);
                if *sign {
                    push_bytes(out, b" = sext i");
                } else {
                    push_bytes(out, b" = zext i");
                }
                push_u64(out, *w as u64);
                out.push(b' ');
                push_val(out, pc, a);
                push_bytes(out, b" to i");
                push_u64(out, *n as u64);
                out.push(b'\n');
            }
            IrOp::Swap(w, a) => {
                push_bytes(out, b"%v");
                push_u64(out, pc as u64);
                push_bytes(out, b"_q = call i");
                push_u64(out, *w as u64);
                push_bytes(out, b" @llvm.bswap.i");
                push_u64(out, *w as u64);
                push_bytes(out, b"(i");
                push_u64(out, *w as u64);
                out.push(b' ');
                push_val(out, pc, a);
                push_bytes(out, b")\n");
            }
            IrOp::Offset(off) => {
                push_bytes(out, b"%addr");
                push_u64(out, pc as u64);
                push_bytes(out, b" = add i64 %v");
                push_u64(out, pc as u64);
                push_bytes(out, b"_x, ");
                push_i64(out, *off as i64);
                out.push(b'\n');
            }
            IrOp::Pointer => {
                push_bytes(out, b"%p");
                push_u64(out, pc as u64);
                push_bytes(out, b" = inttoptr i64 %addr");
                push_u64(out, pc as u64);
                push_bytes(out, b" to ptr\n");
            }
            IrOp::LoadMem(w) => {
                push_bytes(out, b"%v");
                push_u64(out, pc as u64);
                push_bytes(out, b"_q = load i");
                push_u64(out, *w as u64);
                push_bytes(out, b", ptr %p");
                push_u64(out, pc as u64);
                push_bytes(out, b", align 1\n");
            }
            IrOp::StoreMem(w, a) => {
                push_bytes(out, b"store i");
                push_u64(out, *w as u64);
                out.push(b' ');
                push_val(out, pc, a);
                push_bytes(out, b", ptr %p");
                push_u64(out, pc as u64);
                push_bytes(out, b", align 1\n");
            }
            IrOp::AlignedMask(w) => {
                push_bytes(out, b"%v");
                push_u64(out, pc as u64);
                push_bytes(out, b"_e = and i64 %addr");
                push_u64(out, pc as u64);
                push_bytes(out, b", ");
                push_u64(out, (*w as u64) / 8 - 1);
                out.push(b'\n');
            }
            IrOp::Guard(a, i) => {
                push_bytes(out, b"br i1 ");
                push_val(out, pc, a);
                push_bytes(out, b", label %ok");
                push_u64(out, pc as u64);
                out.push(b'_');
                push_u64(out, *i as u64);
                push_bytes(out, b", label %fail\n");
            }
            IrOp::Label(i) => {
                push_bytes(out, b"ok");
                push_u64(out, pc as u64);
                out.push(b'_');
                push_u64(out, *i as u64);
                push_bytes(out, b":\n");
            }
            IrOp::AtomicRmw(op, w, a) => {
                push_bytes(out, b"%v");
                push_u64(out, pc as u64);
                push_bytes(out, b"_q = atomicrmw ");
                push_rmw_name(out, op);
                push_bytes(out, b" ptr %p");
                push_u64(out, pc as u64);
                push_bytes(out, b", i");
                push_u64(out, *w as u64);
                out.push(b' ');
                push_val(out, pc, a);
                push_bytes(out, b" seq_cst\n");
            }
            IrOp::CmpXchg(w, a, c) => {
                push_bytes(out, b"%pair");
                push_u64(out, pc as u64);
                push_bytes(out, b" = cmpxchg ptr %p");
                push_u64(out, pc as u64);
                push_bytes(out, b", i");
                push_u64(out, *w as u64);
                out.push(b' ');
                push_val(out, pc, c);
                push_bytes(out, b", i");
                push_u64(out, *w as u64);
                out.push(b' ');
                push_val(out, pc, a);
                push_bytes(out, b" seq_cst seq_cst\n");
            }
            IrOp::Extract(w) => {
                push_bytes(out, b"%v");
                push_u64(out, pc as u64);
                push_bytes(out, b"_q = extractvalue {i");
                push_u64(out, *w as u64);
                push_bytes(out, b", i1} %pair");
                push_u64(out, pc as u64);
                push_bytes(out, b", 0\n");
            }
            IrOp::EnvPresent => {
                push_bytes(out, b"%v");
                push_u64(out, pc as u64);
                push_bytes(out, b"_a = icmp ne ptr %e, null\n");
            }
            IrOp::Field(t, i) => {
                push_val(out, pc, t);
                push_bytes(out, b" = getelementptr %env, ptr %e, i32 0, i32 ");
                push_u64(out, *i as u64);
                out.push(b'\n');
            }
            IrOp::Count => {
                push_bytes(out, b"%v");
                push_u64(out, pc as u64);
                push_bytes(out, b"_c = load i32, ptr %v");
                push_u64(out, pc as u64);
                push_bytes(out, b"_b\n");
            }
            IrOp::Table => {
                push_bytes(out, b"%v");
                push_u64(out, pc as u64);
                push_bytes(out, b"_e = load ptr, ptr %v");
                push_u64(out, pc as u64);
                push_bytes(out, b"_d\n");
            }
            IrOp::Bound(bound) => {
                push_bytes(out, b"%v");
                push_u64(out, pc as u64);
                push_bytes(out, b"_f = icmp ugt i32 %v");
                push_u64(out, pc as u64);
                push_bytes(out, b"_c, ");
                push_u64(out, *bound as u64);
                out.push(b'\n');
            }
            IrOp::Present(t, a) => {
                push_val(out, pc, t);
                push_bytes(out, b" = icmp ne ptr ");
                push_val(out, pc, a);
                push_bytes(out, b", null\n");
            }
            IrOp::Element(idx) => {
                push_bytes(out, b"%slot");
                push_u64(out, pc as u64);
                push_bytes(out, b" = getelementptr i64, ptr %v");
                push_u64(out, pc as u64);
                push_bytes(out, b"_e, i64 ");
                push_u64(out, *idx as u64);
                out.push(b'\n');
            }
            IrOp::Lookup(true) => {
                push_bytes(out, b"%v");
                push_u64(out, pc as u64);
                push_bytes(out, b"_x = load ptr, ptr %slot");
                push_u64(out, pc as u64);
                out.push(b'\n');
            }
            IrOp::Lookup(false) => {
                push_bytes(out, b"%v");
                push_u64(out, pc as u64);
                push_bytes(out, b"_q = load i64, ptr %slot");
                push_u64(out, pc as u64);
                out.push(b'\n');
            }
            IrOp::Argument(r) => {
                if !args.is_empty() {
                    push_bytes(args, b", ");
                }
                push_bytes(args, b"i64 %arg");
                push_u64(args, pc as u64);
                args.push(b'_');
                push_u64(args, *r as u64);
                push_bytes(out, b"%arg");
                push_u64(out, pc as u64);
                out.push(b'_');
                push_u64(out, *r as u64);
                push_bytes(out, b" = load i64, ptr %r");
                push_u64(out, *r as u64);
                out.push(b'\n');
            }
            IrOp::Invoke => {
                push_bytes(out, b"%v");
                push_u64(out, pc as u64);
                push_bytes(out, b"_q = call i64 ");
                push_bytes(out, callee);
                out.push(b'(');
                push_bytes(out, args);
                push_bytes(out, b")\n");
            }
            IrOp::Call(t) => {
                push_bytes(out, b"%v");
                push_u64(out, pc as u64);
                push_bytes(out, b"_q = call i64 @run(ptr %e, i32 ");
                push_u64(out, *t as u64);
                push_bytes(out, b", ");
                push_bytes(out, args);
                push_bytes(out, b")\n");
            }
            IrOp::Return(a) => {
                push_bytes(out, b"ret i64 ");
                push_val(out, pc, a);
                out.push(b'\n');
            }
            IrOp::JumpTo(t) => {
                push_bytes(out, b"br label %b");
                push_u64(out, *t as u64);
                out.push(b'\n');
            }
            IrOp::Next(n) => {
                push_bytes(out, b"br label %b");
                push_u64(out, pc.saturating_add(*n as usize) as u64);
                out.push(b'\n');
            }
            IrOp::BranchIf(a, t) => {
                push_bytes(out, b"br i1 ");
                push_val(out, pc, a);
                push_bytes(out, b", label %b");
                push_u64(out, *t as u64);
                push_bytes(out, b", label %b");
                push_u64(out, pc.saturating_add(1) as u64);
                out.push(b'\n');
            }
        }
        k += 1;
    }
}

fn is_arg1(op: &IrOp) -> bool {
    match op {
        IrOp::Argument(r) => *r == 1,
        _ => false,
    }
}

fn find_arg1(ops: &[IrOp]) -> Option<usize> {
    let mut i = 0;
    let mut found = None;
    while found.is_none() && i < ops.len() {
        if is_arg1(&ops[i]) {
            found = Some(i);
        }
        i += 1;
    }
    found
}

fn read_u32_le(b: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    if end > b.len() {
        return None;
    }
    Some(u32::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
    ]))
}

fn emit_one_insn<H: IrHost>(
    host: &mut H,
    out: &mut Vec<u8>,
    declarations: &mut Vec<Vec<u8>>,
    bytes: &[u8],
    cfg: EmitConfig,
    entry: &[u8],
    op: &(usize, Bpf),
) -> Option<()> {
    let pc = op.0;
    let insn = &op.1;
    push_bytes(out, b"b");
    push_u64(out, pc as u64);
    push_bytes(out, b":\n");
    let mut args: Vec<u8> = Vec::new();
    let mut callee: Vec<u8> = Vec::new();
    let mut handled_lddw = false;
    if cfg.standalone {
        match insn {
            Bpf::Local(_) => return None,
            Bpf::Helper(id) => {
                let name = match host.helper_name(*id) {
                    Some(custom) => custom,
                    None => {
                        let mut def_name = Vec::new();
                        push_bytes(&mut def_name, b"_bpf_helper_ext_");
                        push_dec4_u32(&mut def_name, *id);
                        def_name
                    }
                };
                if !symbol_valid(&name) || bytes_eq(&name, entry) {
                    return None;
                }
                let mut decl = Vec::new();
                push_bytes(&mut decl, b"declare i64 @");
                push_bytes(&mut decl, &name);
                push_bytes(&mut decl, b"(i64, i64, i64, i64, i64)");
                declarations.push(decl);
                callee.push(b'@');
                push_bytes(&mut callee, &name);
            }
            Bpf::Slot(dst, _) => {
                handled_lddw = true;
                let base_off = pc.checked_mul(8)?;
                let end_off = base_off.checked_add(16)?;
                if end_off > bytes.len() {
                    return None;
                }
                let src = bytes[base_off + 1] >> 4;
                let id = read_u32_le(bytes, base_off + 4)?;
                let off = read_u32_le(bytes, base_off + 12)? as i32;
                let mut value = Vec::new();
                if src == 0 {
                    return None;
                }
                if let Some(base) = host.resolve_lddw(src, id) {
                    let delta = if src == 2 || src == 6 { off as i64 } else { 0 };
                    push_u64(&mut value, base.wrapping_add((delta) as u64));
                } else if cfg.object && src == 1 {
                    push_u64(&mut value, id as u64);
                } else if cfg.object && src == 2 {
                    let mut decl = Vec::new();
                    push_bytes(&mut decl, b"declare i64 @__lddw_helper_map_val(i64)");
                    declarations.push(decl);
                    push_bytes(out, b"%map");
                    push_u64(out, pc as u64);
                    push_bytes(out, b" = call i64 @__lddw_helper_map_val(i64 ");
                    push_u64(out, id as u64);
                    push_bytes(out, b")\n%val");
                    push_u64(out, pc as u64);
                    push_bytes(out, b" = add i64 %map");
                    push_u64(out, pc as u64);
                    push_bytes(out, b", ");
                    push_i64(out, off as i64);
                    out.push(b'\n');
                    push_bytes(&mut value, b"%val");
                    push_u64(&mut value, pc as u64);
                } else {
                    let mut global = Vec::new();
                    push_bytes(&mut global, b"@__llvmbpf_pseudo_");
                    match src {
                        1 => {
                            push_bytes(&mut global, b"map_fd_");
                            push_hex_u32(&mut global, id);
                        }
                        2 => {
                            push_bytes(&mut global, b"map_value_fd_");
                            push_hex_u32(&mut global, id);
                            push_bytes(&mut global, b"_off_");
                            push_hex_u32(&mut global, off as u32);
                        }
                        3 => {
                            push_bytes(&mut global, b"var_addr_");
                            push_hex_u32(&mut global, id);
                        }
                        4 => {
                            push_bytes(&mut global, b"code_addr_");
                            push_hex_u32(&mut global, id);
                        }
                        5 => {
                            push_bytes(&mut global, b"map_idx_");
                            push_hex_u32(&mut global, id);
                        }
                        6 => {
                            push_bytes(&mut global, b"map_value_idx_");
                            push_hex_u32(&mut global, id);
                            push_bytes(&mut global, b"_off_");
                            push_hex_u32(&mut global, off as u32);
                        }
                        _ => return None,
                    }
                    let mut decl = global.clone();
                    push_bytes(&mut decl, b" = external global i8");
                    declarations.push(decl);
                    push_bytes(&mut value, b"ptrtoint (ptr ");
                    push_bytes(&mut value, &global);
                    push_bytes(&mut value, b" to i64)");
                }
                push_bytes(out, b"store i64 ");
                push_bytes(out, &value);
                push_bytes(out, b", ptr %r");
                push_u64(out, *dst as u64);
                push_bytes(out, b"\nbr label %b");
                push_u64(out, pc.saturating_add(2) as u64);
                out.push(b'\n');
            }
            Bpf::Immediate(dst, _) if cfg.symbolic_constants => {
                handled_lddw = true;
                let base_off = pc.checked_mul(8)?;
                let end_off = base_off.checked_add(16)?;
                if end_off > bytes.len() {
                    return None;
                }
                let src = bytes[base_off + 1] >> 4;
                if src != 0 {
                    return None;
                }
                let id = read_u32_le(bytes, base_off + 4)?;
                let off = read_u32_le(bytes, base_off + 12)?;
                let mut global = Vec::new();
                push_bytes(&mut global, b"@__llvmbpf_pseudo_const64_");
                push_hex_u32(&mut global, off);
                push_hex_u32(&mut global, id);
                let mut decl = global.clone();
                push_bytes(&mut decl, b" = external global i8");
                declarations.push(decl);
                push_bytes(out, b"store i64 ptrtoint (ptr ");
                push_bytes(out, &global);
                push_bytes(out, b" to i64), ptr %r");
                push_u64(out, *dst as u64);
                push_bytes(out, b"\nbr label %b");
                push_u64(out, pc.saturating_add(2) as u64);
                out.push(b'\n');
            }
            _ => {}
        }
    } else if let Bpf::Helper(_) = insn {
        push_bytes(&mut callee, b"%v");
        push_u64(&mut callee, pc as u64);
        push_bytes(&mut callee, b"_x");
    }
    if !handled_lddw {
        let plan = lower_insn(insn.clone());
        match plan {
            IrPlan::Short(a) => emit_ops(out, &a, 0, pc, &callee, &mut args),
            IrPlan::Block(a) => emit_ops(out, &a, 0, pc, &callee, &mut args),
            IrPlan::Calc(a, b, c) => {
                emit_ops(out, &a, 0, pc, &callee, &mut args);
                emit_ops(out, &b, 0, pc, &callee, &mut args);
                emit_ops(out, &c, 0, pc, &callee, &mut args);
            }
            IrPlan::Lookup(a, b) => {
                if cfg.standalone {
                    let start = find_arg1(&b)?;
                    emit_ops(out, &b, start, pc, &callee, &mut args);
                } else {
                    emit_ops(out, &a, 0, pc, &callee, &mut args);
                    emit_ops(out, &b, 0, pc, &callee, &mut args);
                }
            }
        }
    }
    Some(())
}

pub fn emit_ir_with<H: IrHost>(
    host: &mut H,
    m: Module,
    bytes: &[u8],
    entry_arg: &[u8],
    cfg: EmitConfig,
) -> Option<Vec<u8>> {
    let mut declarations: Vec<Vec<u8>> = Vec::new();
    let mut out: Vec<u8> = Vec::new();
    push_bytes(
        &mut out,
        b"\n%env = type { ptr, i32, i32, ptr }\ndeclare void @llvm.memset.inline.p0.i64(ptr, i8, i64 immarg, i1 immarg)\ndeclare i16 @llvm.bswap.i16(i16)\ndeclare i32 @llvm.bswap.i32(i32)\ndeclare i64 @llvm.bswap.i64(i64)\n",
    );
    let mut entry: Vec<u8> = Vec::new();
    if cfg.standalone {
        if entry_arg.is_empty() {
            return None;
        }
        push_bytes(&mut entry, entry_arg);
    } else {
        push_bytes(&mut entry, b"bpf_main");
    }
    if !symbol_valid(&entry) {
        return None;
    }
    if cfg.standalone {
        push_bytes(&mut out, b"define i64 @");
        push_bytes(&mut out, &entry);
        push_bytes(&mut out, b"(ptr %mem");
        if !cfg.context_only {
            push_bytes(&mut out, b", i64 %a2");
        }
        push_bytes(&mut out, b") {\n%a1 = ptrtoint ptr %mem to i64\n");
        let mut reg = if cfg.context_only { 2u64 } else { 3u64 };
        while reg <= 9 {
            push_bytes(&mut out, b"%a");
            push_u64(&mut out, reg);
            push_bytes(&mut out, b" = add i64 0, 0\n");
            reg += 1;
        }
        push_bytes(&mut out, b"%pc = add i32 0, 0\n");
    } else {
        push_bytes(
            &mut out,
            b"define i64 @bpf_main(ptr %mem, i64 %len, ptr %e) section \".text.bpf_main\" {\n %base = ptrtoint ptr %mem to i64\n %ret = call i64 @run(ptr %e, i32 0, i64 %base, i64 %len, i64 0, i64 0, i64 0, i64 0, i64 0, i64 0, i64 0)\n ret i64 %ret\n}\ndefine internal i64 @run(ptr %e, i32 %pc, i64 %a1, i64 %a2, i64 %a3, i64 %a4, i64 %a5, i64 %a6, i64 %a7, i64 %a8, i64 %a9) {\n",
        );
    }
    push_bytes(
        &mut out,
        b" %stack = alloca [512 x i8], align 16\n call void @llvm.memset.inline.p0.i64(ptr %stack, i8 0, i64 512, i1 false)\n %top = getelementptr i8, ptr %stack, i64 512\n %a10 = ptrtoint ptr %top to i64\n %a0 = add i64 0, 0\n",
    );
    let mut r = 0u64;
    while r <= 10 {
        push_bytes(&mut out, b"%r");
        push_u64(&mut out, r);
        push_bytes(&mut out, b" = alloca i64\nstore i64 %a");
        push_u64(&mut out, r);
        push_bytes(&mut out, b", ptr %r");
        push_u64(&mut out, r);
        out.push(b'\n');
        r += 1;
    }
    push_bytes(&mut out, b"switch i32 %pc, label %b0 [\n");
    let mut labels: Vec<usize> = Vec::new();
    let mut idx = 0;
    while idx < m.ops.len() {
        if let Bpf::Local(p) = m.ops[idx].1 {
            labels.push(p);
        }
        idx += 1;
    }
    sort_dedup_usize(&mut labels);
    let mut li = 0;
    while li < labels.len() {
        push_bytes(&mut out, b"i32 ");
        push_u64(&mut out, labels[li] as u64);
        push_bytes(&mut out, b", label %b");
        push_u64(&mut out, labels[li] as u64);
        out.push(b'\n');
        li += 1;
    }
    push_bytes(&mut out, b"]\nfail:\nret i64 0\n");

    let mut op_idx = 0;
    let mut ok = true;
    while ok && op_idx < m.ops.len() {
        if emit_one_insn(
            host,
            &mut out,
            &mut declarations,
            bytes,
            cfg,
            &entry,
            &m.ops[op_idx],
        )
        .is_none()
        {
            ok = false;
        }
        op_idx += 1;
    }
    if !ok {
        return None;
    }
    push_bytes(&mut out, b"}\n");
    sort_dedup_decls(&mut declarations);
    let mut di = 0;
    while di < declarations.len() {
        push_bytes(&mut out, &declarations[di]);
        out.push(b'\n');
        di += 1;
    }
    Some(out)
}
