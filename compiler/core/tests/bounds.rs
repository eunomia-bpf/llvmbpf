use llvmbpf_compiler_core::{decode_program, registers, valid_prog};
#[test]
fn direct_stack_bounds() {
    for (ops, size) in [
        (&[0x71, 0x91, 0x72, 0x73][..], 1),
        (&[0x69, 0x89, 0x6a, 0x6b][..], 2),
        (&[0x61, 0x81, 0x62, 0x63, 0xc3][..], 4),
        (&[0x79, 0x7a, 0x7b, 0xdb][..], 8),
    ] {
        for &op in ops {
            for off in [
                i16::MIN,
                -520,
                -513,
                -512,
                -511,
                -8,
                -4,
                -2,
                -1,
                0,
                i16::MAX,
            ] {
                let regs = if op & 7 == 1 { 0xa0 } else { 0x0a };
                let mut b = [0u8; 16];
                b[0] = op;
                b[1] = regs;
                b[2..4].copy_from_slice(&off.to_le_bytes());
                b[8] = 0x95;
                let expected = off >= -512 && i32::from(off) + size <= 0;
                assert_eq!(valid_prog(&b), expected, "op={op:x} off={off}");
                assert_eq!(decode_program(&b).is_some(), expected);
                // The same offsets through r1 remain structurally valid.
                b[1] = if op & 7 == 1 { 0x10 } else { 0x01 };
                assert!(valid_prog(&b));
            }
        }
    }
}
#[test]
fn boundaries() {
    let mut b = [0u8; 32];
    b[0] = 5;
    b[8] = 24;
    b[24] = 0x95;
    assert!(decode_program(&b).is_some());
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
