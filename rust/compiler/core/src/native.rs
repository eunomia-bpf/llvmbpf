use super::*;

pub(crate) fn bytes(code: &mut Vec<u8>, part: &[u8]) {
    let mut i = 0;
    while i < part.len() {
        code.push(part[i]);
        i += 1;
    }
}

pub(crate) fn word(code: &mut Vec<u8>, value: u32) {
    bytes(code, &value.to_le_bytes());
}

// The first pass records offsets indexed by wire PC (including LDDW holes).
// All branches have fixed lengths, so the second pass needs no relocations.
fn emit(program: &Module, arch: u32, offsets: &mut Vec<usize>, layout: bool) -> (Vec<u8>, usize) {
    let mut code = Vec::new();
    if arch == 1 {
        x86_64::frame(&mut code, false);
    } else {
        aarch64::frame(&mut code, false);
    }
    let mut padding = 0;
    let mut index = 0;
    while index < program.ops.len() {
        let (pc, op) = &program.ops[index];
        // The layout pass counts padding without materializing it. The
        // second pass fills gaps before emitting PC-relative instructions.
        let start = code.len();
        if !layout {
            while code.len() < offsets[*pc] {
                if arch == 1 {
                    code.push(0x90);
                } else {
                    word(&mut code, 0xd503201f);
                }
            }
        }
        let dest = if layout {
            0
        } else {
            match op {
                Bpf::Branch(_, _, _, _, t) | Bpf::Jump(t) | Bpf::Local(t) => offsets[*t],
                _ => 0,
            }
        };
        if arch == 1 {
            x86_64::emit(&mut code, op, dest);
        } else {
            aarch64::emit(&mut code, op, dest);
        }
        if layout {
            let next = validator::anchor(start + padding) + 256;
            if code.len() + padding > next {
                padding = next - start;
            }
            while offsets.len() <= *pc {
                offsets.push(start + padding);
            }
        }
        index += 1;
    }
    (code, padding)
}

fn checked_image(arch: u32, image: Vec<u8>) -> Option<Vec<u8>> {
    if validator::verify_native(arch, &image[32..], 0) {
        Some(image)
    } else {
        None
    }
}

fn compile(bytecode: &[u8], arch: u32) -> Option<Vec<u8>> {
    let program = decode_program(bytecode)?;
    let mut offsets = Vec::new();
    let size = {
        let (layout, padding) = emit(&program, arch, &mut offsets, true);
        layout.len() + padding
    };
    // AArch64 B has a signed 26-bit displacement in words.
    if size >= 1 << 27 {
        return None;
    }
    let (code, _) = emit(&program, arch, &mut offsets, false);
    let mut image = Vec::new();
    word(&mut image, 0x46504256);
    word(&mut image, 1 + (arch << 16));
    word(&mut image, 0);
    word(&mut image, size as u32);
    word(&mut image, program.helpers);
    word(&mut image, program.slots.len() as u32);
    word(&mut image, 0);
    word(&mut image, 0);
    bytes(&mut image, &code);
    checked_image(arch, image)
}

pub fn compile_native_x86_64(bytecode: &[u8]) -> Option<Vec<u8>> {
    compile(bytecode, 1)
}

pub fn compile_native_aarch64(bytecode: &[u8]) -> Option<Vec<u8>> {
    compile(bytecode, 2)
}
