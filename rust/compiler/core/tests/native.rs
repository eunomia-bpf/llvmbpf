use llvmbpf_compiler_core::{compile_native_aarch64, compile_native_x86_64};

#[test]
fn checked_images_have_exact_headers() {
    let input = [
        0xb7, 0, 0, 0, 42, 0, 0, 0, // mov64
        0x15, 0, 1, 0, 42, 0, 0, 0, // jeq
        0x85, 0, 0, 0, 1, 0, 0, 0, // helper
        0x95, 0, 0, 0, 0, 0, 0, 0,
    ];
    for (arch, image) in [
        (1, compile_native_x86_64(&input)),
        (2, compile_native_aarch64(&input)),
    ] {
        let image = image.unwrap();
        assert_eq!(&image[..6], b"VBPF\x01\0");
        assert_eq!(image[6], arch);
        assert_eq!(image[16], 2);
        let size = u32::from_le_bytes(image[12..16].try_into().unwrap());
        assert_eq!(size as usize, image.len() - 32);
    }
}
