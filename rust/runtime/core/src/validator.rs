// Decode the direct backend's restricted instruction language. A complete
// guarded table lookup is one unit: no branch may enter its interior.
fn little(code: &[u8], pos: usize) -> u32 {
    u32::from_le_bytes([code[pos], code[pos + 1], code[pos + 2], code[pos + 3]])
}

fn matches_at(code: &[u8], pos: usize, pattern: &[u8]) -> bool {
    let mut i = 0;
    while i < pattern.len() && pos + i < code.len() && code[pos + i] == pattern[i] {
        i += 1;
    }
    i == pattern.len()
}

fn x86_guard(code: &[u8], pos: usize, cond: u8) -> bool {
    matches_at(
        code,
        pos,
        &[cond, 8, 0x31, 0xc0, 0x48, 0x8d, 0x65, 96, 0x5d, 0xc3],
    )
}

fn x86_lookup(code: &[u8], pos: usize) -> usize {
    if code.len() - pos < 56 {
        return 0;
    }
    let helper = code[pos + 24] == 8;
    if !matches_at(code, pos, &[0x48, 0x8b, 0x45, 88, 0x48, 0x85, 0xc0])
        || !x86_guard(code, pos + 7, 0x75)
        || code[pos + 17] != 0xb9
        || !matches_at(code, pos + 22, &[0x39, 0x48, if helper { 8 } else { 12 }])
        || !x86_guard(code, pos + 25, 0x77)
        || !matches_at(
            code,
            pos + 35,
            &[
                0x48,
                0x8b,
                0x40,
                if helper { 0 } else { 16 },
                0x48,
                0x85,
                0xc0,
            ],
        )
        || !x86_guard(code, pos + 42, 0x75)
        || !matches_at(code, pos + 52, &[0x48, 0x8b, 4, 0xc8])
    {
        return 0;
    }
    if !helper {
        return 56;
    }
    if matches_at(code, pos + 56, &[0x48, 0x85, 0xc0])
        && x86_guard(code, pos + 59, 0x75)
        && matches_at(
            code,
            pos + 69,
            &[
                0x48, 0x8b, 0x7d, 8, 0x48, 0x8b, 0x75, 16, 0x48, 0x8b, 0x55, 24, 0x48, 0x8b, 0x4d,
                32, 0x4c, 0x8b, 0x45, 40, 0xff, 0xd0,
            ],
        )
    {
        91
    } else {
        0
    }
}

fn x86_alu(code: &[u8], pos: usize) -> usize {
    let op = code[pos];
    if op == 0x99 {
        return 1;
    }
    if code.len() - pos < 2 {
        return 0;
    }
    let mode = code[pos + 1];
    match (op, mode) {
        (0x01 | 0x09 | 0x21 | 0x31, 0xc8 | 0xce)
        | (0x29 | 0x39, 0xc8)
        | (0x31, 0xc0 | 0xd2)
        | (0x85, 0xc8 | 0xc9)
        | (0x89, 0xc0 | 0xc8 | 0xce | 0xd0 | 0xc6 | 0x0a)
        | (0x8b, 2)
        | (0xd3, 0xe0 | 0xe8 | 0xf8)
        | (0xf7, 0xd8 | 0xf1 | 0xf9)
        | (0x0f, 0xc8) => 2,
        (0x83, 0xf9) if matches_at(code, pos + 2, &[0xff]) => 3,
        (0x0f, 0xaf | 0xbe | 0xbf) if matches_at(code, pos + 2, &[0xc1]) => 3,
        _ => 0,
    }
}

fn x86_size(code: &[u8], pos: usize) -> usize {
    let op = code[pos];
    let left = code.len() - pos;
    if matches_at(code, pos, &[0x48, 0x8b, 0x45, 88]) {
        return x86_lookup(code, pos);
    }
    match op {
        0x90 | 0x55 | 0x5d | 0xc3 => 1,
        0xe8 | 0xe9 | 0xb9 => 5,
        0xeb | 0x74 | 0x75 => 2,
        0x0f if left >= 2 && matches!(code[pos+1], 0x82..=0x87 | 0x8c..=0x8f) => 6,
        0x0f if matches_at(code, pos + 1, &[0xb7, 0xc0])
            || matches_at(code, pos + 1, &[0xb6, 2])
            || matches_at(code, pos + 1, &[0xb7, 2]) =>
        {
            3
        }
        0x88 if matches_at(code, pos + 1, &[0x0a]) => 2,
        0xf6 if matches_at(code, pos + 1, &[0xc2, 3]) || matches_at(code, pos + 1, &[0xc2, 7]) => 3,
        0x66 if matches_at(code, pos + 1, &[0xc1, 0xc0, 8]) => 4,
        0x66 if matches_at(code, pos + 1, &[0x89, 0x0a]) => 3,
        0xf0 if matches_at(code, pos + 1, &[0x0f, 0xb1, 0x0a])
            || matches_at(code, pos + 1, &[0x0f, 0xb1, 0x32]) =>
        {
            4
        }
        0xf0 if matches_at(code, pos + 1, &[0x48, 0x0f, 0xb1, 0x0a])
            || matches_at(code, pos + 1, &[0x48, 0x0f, 0xb1, 0x32]) =>
        {
            5
        }
        0xf3 if matches_at(code, pos + 1, &[0x48, 0xab])
            || matches_at(code, pos + 1, &[0x48, 0xa5]) =>
        {
            3
        }
        0x49 if matches_at(code, pos + 1, &[0x89, 0xeb])
            || matches_at(code, pos + 1, &[0x89, 0xf8]) =>
        {
            3
        }
        0x49 if matches_at(code, pos + 1, &[0x8d, 0x73, 8])
            || matches_at(code, pos + 1, &[0x8b, 0x53, 88]) =>
        {
            4
        }
        0x4c if matches_at(code, pos + 1, &[0x89, 0x45, 8]) => 4,
        0x48 if left >= 2 => {
            if code[pos + 1] == 0xb8 {
                return 10;
            }
            if left < 3 {
                return 0;
            }
            match (code[pos + 1], code[pos + 2]) {
                (0x8b, 0x45 | 0x4d | 0x55) | (0x89, 0x45)
                    if left >= 4 && code[pos + 3] <= 80 && code[pos + 3] & 7 == 0 =>
                {
                    4
                }
                (0x89, 0xe7) | (0x63, 0xc1 | 2) => 3,
                (0x89, 0x75) if matches_at(code, pos + 3, &[16]) => 4,
                (0x89, 0x6d) if matches_at(code, pos + 3, &[80]) => 4,
                (0x89, 0x55) if matches_at(code, pos + 3, &[88]) => 4,
                (0x8d, 0x65) if matches_at(code, pos + 3, &[96]) => 4,
                (0x8d, 0x7d) if matches_at(code, pos + 3, &[8]) => 4,
                (0x8d, 0xac) if matches_at(code, pos + 3, &[0x24, 0, 2, 0, 0]) => 8,
                (0x81, 0xec) if matches_at(code, pos + 3, &[96, 2, 0, 0]) => 7,
                (0x81, 0xc2) | (0xc7, 0xc1) => 7,
                (0x0f, 0xbe | 0xbf) if matches_at(code, pos + 3, &[2]) => 4,
                _ => {
                    let len = x86_alu(code, pos + 1);
                    if len == 0 {
                        0
                    } else {
                        len + 1
                    }
                }
            }
        }
        _ => x86_alu(code, pos),
    }
}

fn arm_guard(code: &[u8], pos: usize, condition: u32) -> bool {
    little(code, pos) == (0x540000a0 | condition)
        && little(code, pos + 4) == 0xd2800000
        && little(code, pos + 8) == 0x910983ff
        && little(code, pos + 12) == 0xa8c17bfd
        && little(code, pos + 16) == 0xd65f03c0
}

fn arm_lookup(code: &[u8], pos: usize) -> usize {
    if code.len() - pos < 96 {
        return 0;
    }
    let helper = little(code, pos + 36) == 0xb940092b;
    if little(code, pos + 4) != 0xf100013f
        || !arm_guard(code, pos + 8, 1)
        || little(code, pos + 28) & 0xffe0001f != 0x5280000a
        || little(code, pos + 32) & 0xffe0001f != 0x72a0000a
        || (!helper && little(code, pos + 36) != 0xb9400d2b)
        || little(code, pos + 40) != 0x6b0a017f
        || !arm_guard(code, pos + 44, 8)
        || little(code, pos + 64) != if helper { 0xf9400129 } else { 0xf9400929 }
        || little(code, pos + 68) != 0xf100013f
        || !arm_guard(code, pos + 72, 1)
        || little(code, pos + 92) != 0xf86a7929
    {
        return 0;
    }
    if !helper {
        return 96;
    }
    if code.len() - pos >= 144
        && little(code, pos + 96) == 0xf100013f
        && arm_guard(code, pos + 100, 1)
        && little(code, pos + 120) == 0xf94007a0
        && little(code, pos + 124) == 0xf9400ba1
        && little(code, pos + 128) == 0xf9400fa2
        && little(code, pos + 132) == 0xf94013a3
        && little(code, pos + 136) == 0xf94017a4
        && little(code, pos + 140) == 0xd63f0120
    {
        144
    } else {
        0
    }
}

fn arm_allowed(insn: u32) -> bool {
    // Register file loads/stores, MOVZ/MOVK and the branch encodings.
    let slot = insn >> 10 & 4095;
    if slot <= 10
        && matches!(
            insn & 0xffc003ff,
            0xf94003a0
                | 0xf94003a9
                | 0xf94003aa
                | 0xf94003ab
                | 0xf9400180
                | 0xf90003a0
                | 0xf90003a9
        )
    {
        return true;
    }
    if matches!(
        insn & 0xffe0001f,
        0x5280000a | 0x72a0000a | 0xd2800009 | 0xf2a00009 | 0xf2c00009 | 0xf2e00009
    ) || insn >> 26 == 5
        || insn & 0xfffffff0 == 0x54000040
    {
        return true;
    }
    // For integer operations the high bit selects W or X registers.
    if matches!(
        insn & 0x7fffffff,
        0x0b0a0129
            | 0x4b0a0129
            | 0x1b0a7d29
            | 0x2a0a0129
            | 0x0a0a0129
            | 0x4a0a0129
            | 0x1aca2129
            | 0x1aca2529
            | 0x1aca2929
            | 0x4b0903e9
            | 0x2a0a03e9
            | 0x1aca0d2b
            | 0x1aca092b
            | 0x1b0aa569
            | 0x2a0b03e9
            | 0x6a0a013f
            | 0x6b0a013f
            | 0x0b0a012c
            | 0x0a0a012c
            | 0x2a0a012c
            | 0x4a0a012c
            | 0x2a0a03ec
            | 0x6b0e013f
    ) {
        return true;
    }
    matches!(
        insn,
        0xaa1d03ec
            | 0xa9bf7bfd
            | 0xd10983ff
            | 0x910803fd
            | 0x910003e9
            | 0xd28004ca
            | 0xa8817d3f
            | 0xf100054a
            | 0x54ffffc1
            | 0xf9402d82
            | 0xf9000ba1
            | 0xf9002bbd
            | 0xf9002fa2
            | 0x910983ff
            | 0xa8c17bfd
            | 0xd65f03c0
            | 0xd2800000
            | 0x540000a0
            | 0x93407d4a
            | 0x93401d49
            | 0x13001d49
            | 0x93403d49
            | 0x13003d49
            | 0x93407d49
            | 0x8b2ac16b
            | 0xf240097f
            | 0xf240057f
            | 0xf94003ae
            | 0xd5033bbf
            | 0x885ffd69
            | 0xc85ffd69
            | 0x54000081
            | 0x880dfd6c
            | 0xc80dfd6c
            | 0x35ffff6d
            | 0x35ffffad
            | 0x5ac00529
            | 0x53003d29
            | 0x5ac00929
            | 0x2a0903e9
            | 0xdac00d29
            | 0x39400169
            | 0x79400169
            | 0xb9400169
            | 0x39800169
            | 0x79800169
            | 0xb9800169
            | 0xf9400169
            | 0x3900016a
            | 0x7900016a
            | 0xb900016a
            | 0xf900016a
            | 0x94000003
    )
}

fn size(arch: u32, code: &[u8], pos: usize) -> usize {
    if arch == 1 {
        return x86_size(code, pos);
    }
    if code.len() - pos < 4 {
        return 0;
    }
    let insn = little(code, pos);
    if insn == 0xf9402fa9 {
        arm_lookup(code, pos)
    } else if insn == 0xd503201f || arm_allowed(insn) {
        4
    } else {
        0
    }
}

// Called only on complete instructions. Short conditional branches inside
// a lookup have fixed verified skips and cannot escape the sequence.
fn branch(arch: u32, code: &[u8], pos: usize, end: usize) -> Option<i64> {
    if arch == 1 {
        let delta = match code[pos] {
            0x74 | 0x75 | 0xeb => code[pos + 1] as i8 as i64,
            0xe8 | 0xe9 => little(code, pos + 1) as i32 as i64,
            0x0f if end - pos == 6 => little(code, pos + 2) as i32 as i64,
            _ => return None,
        };
        Some(end as i64 + delta)
    } else {
        let insn = little(code, pos);
        let delta = if insn & 0x7c000000 == 0x14000000 {
            (insn << 6) as i32 >> 6
        } else if insn >> 24 == 0x54 || insn >> 24 == 0x35 {
            (insn << 8) as i32 >> 13
        } else {
            return None;
        };
        Some(pos as i64 + 4 * delta as i64)
    }
}

// Every 256-byte boundary is a decoder restart point. The complete
// sequential pass rejects any instruction or dispatch crossing one.
pub(crate) fn anchor(pos: usize) -> usize {
    pos / 256 * 256
}

fn boundary(arch: u32, code: &[u8], target: i64) -> bool {
    if target < 0 || target >= code.len() as i64 {
        return false;
    }
    let mut pos = anchor(target as usize);
    while pos < target as usize {
        let len = size(arch, code, pos);
        if len == 0 {
            return false;
        }
        pos += len;
    }
    pos == target as usize
}

fn terminal(arch: u32, code: &[u8], pos: usize) -> bool {
    if arch == 1 {
        matches!(code[pos], 0xc3 | 0xe9 | 0xeb)
    } else {
        let insn = little(code, pos);
        insn == 0xd65f03c0 || insn >> 26 == 5
    }
}

// Keep exception entry opcodes out of the grammar even if new encodings
// are added to the size decoder. Only inspect instruction starts.
fn user_opcode(arch: u32, code: &[u8], pos: usize) -> bool {
    if arch == 2 {
        return code[pos + 3] != 0xd4;
    }
    let first = code[pos];
    if first == 0x0f {
        let second = code[pos + 1];
        return second != 0x05
            && second != 0x34
            && second != 0x0b
            && second != 0x30
            && second != 0x32;
    }
    first != 0xcd && first != 0xcc && first != 0xf4 && first != 0xfa && first != 0xfb
}

fn valid_step(arch: u32, code: &[u8], pos: usize, end: usize) -> bool {
    if end <= pos || end > code.len() || (end == code.len() && !terminal(arch, code, pos)) {
        return false;
    }
    if end > anchor(pos) + 256 || !user_opcode(arch, code, pos) {
        return false;
    }
    match branch(arch, code, pos, end) {
        None => true,
        Some(target) => boundary(arch, code, target),
    }
}

pub fn verify_native(arch: u32, code: &[u8], entry: usize) -> bool {
    if (arch != 1 && arch != 2) || code.is_empty() || code.len() >= 1 << 27 || entry != 0 {
        return false;
    }
    scan(arch, code)
}

fn scan(arch: u32, code: &[u8]) -> bool {
    let mut pos = 0;
    let mut valid = true;
    while valid && pos < code.len() {
        let end = pos + size(arch, code, pos);
        valid = valid_step(arch, code, pos, end);
        pos = end;
    }
    valid
}
