use llvmbpf_runtime::{parse, Image};

#[test]
fn runtime_rejects_malformed_and_overflow_images() {
    assert!(parse(&[], 1, 1 << 20, 4096).is_none());
    assert!(parse(&[0u8; 31], 1, 1 << 20, 4096).is_none());

    let mut bad = vec![0u8; 36];
    bad[0..4].copy_from_slice(b"VBPF");
    bad[4..6].copy_from_slice(&1u16.to_le_bytes());
    bad[6..8].copy_from_slice(&1u16.to_le_bytes());
    bad[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(parse(&bad, 1, 1 << 20, 4096).is_none());
    assert!(Image::load(&bad, 1 << 20).is_none());
}
