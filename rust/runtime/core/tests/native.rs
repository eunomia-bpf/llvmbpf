use llvmbpf_runtime_core::verify_native;

#[test]
fn distinguish_immediates_from_instructions() {
    let code = [0x48, 0xb8, 0x0f, 5, 0xcc, 0xcd, 0x80, 0, 0, 0, 0xc3];
    assert!(verify_native(1, &code, 0));
    assert!(!verify_native(1, &code, 2));
    for len in 0..code.len() {
        assert!(!verify_native(1, &code[..len], 0));
    }
    let ret = 0xd65f03c0_u32.to_le_bytes();
    assert!(verify_native(2, &ret, 0));
    assert!(!verify_native(2, &ret, 1));
    assert!(!verify_native(3, &ret, 0));
}

#[test]
fn restart_points_cannot_split_an_instruction() {
    let mut code = [0x90; 266];
    code[255] = 0x48;
    code[256] = 0xb8;
    code[265] = 0xc3;
    assert!(!verify_native(1, &code, 0));
    code[255] = 0x90;
    code[256] = 0x90;
    assert!(verify_native(1, &code, 0));
}
