use llvmbpf_compiler::{
    compile_aot, compile_aot_object, emit_llvm_ir, emit_llvm_ir_with_options, Options, ARCH_RISCV64,
};

fn program(src: u64) -> Vec<u8> {
    // r1 = lddw(7, -2), call helper 14 twice, exit.
    let load = 0x0000_0007_0000_0118 | (src << 12);
    let call = 0x0000_000e_0000_0085;
    [load, 0xffff_fffe_0000_0000, call, call, 0x95]
        .map(u64::to_le_bytes)
        .concat()
}

#[test]
fn standalone_entry_and_helpers() {
    let b = program(1);
    let ir = emit_llvm_ir_with_options(&b, &Options::default()).unwrap();
    assert!(ir.contains("define i64 @bpf_main(ptr %mem, i64 %a2)"));
    assert_eq!(ir.matches("call i64 @_bpf_helper_ext_0014(").count(), 2);
    assert_eq!(
        ir.matches("declare i64 @_bpf_helper_ext_0014(i64, i64, i64, i64, i64)")
            .count(),
        1
    );
    assert!(!ir.contains("getelementptr %env"));
    let legacy = emit_llvm_ir(&b).unwrap();
    assert!(legacy.contains("getelementptr %env") && !legacy.contains("_bpf_helper_ext_"));

    let opts = Options {
        entry: Some("probe"),
        helper_name: Some(&|id| (id == 14).then(|| "lookup".into())),
        context_only: true,
        ..Default::default()
    };
    let ir = emit_llvm_ir_with_options(&b, &opts).unwrap();
    assert!(ir.contains("define i64 @probe(ptr %mem)"));
    assert!(ir.contains("call i64 @lookup("));
    let obj = compile_aot_object(&b, 1, &opts).unwrap();
    assert!(has_symbol(&obj, "probe") && has_symbol(&obj, "lookup"));
}

fn has_symbol(obj: &[u8], name: &str) -> bool {
    obj.split(|&b| b == 0).any(|s| s == name.as_bytes())
}

#[test]
fn lddw_symbols_and_relocatable_objects() {
    let opts = Options {
        symbolic_constants: true,
        ..Default::default()
    };
    for (src, suffix) in [
        "const64_fffffffe00000007",
        "map_fd_00000007",
        "map_value_fd_00000007_off_fffffffe",
        "var_addr_00000007",
        "code_addr_00000007",
        "map_idx_00000007",
        "map_value_idx_00000007_off_fffffffe",
    ]
    .iter()
    .enumerate()
    {
        let b = program(src as u64);
        let name = format!("__llvmbpf_pseudo_{suffix}");
        let ir = emit_llvm_ir_with_options(&b, &opts).unwrap();
        assert!(ir.contains(&format!("@{name} = external global i8")));
        assert!(ir.contains(&format!("ptrtoint (ptr @{name} to i64)")));
        for (arch, machine) in [(1, 62), (2, 183), (ARCH_RISCV64, 243)] {
            let obj = compile_aot_object(&b, arch, &opts).unwrap();
            assert_eq!(&obj[..6], b"\x7fELF\x02\x01");
            assert_eq!(&obj[16..20], &[1, 0, machine, 0]);
            assert!(has_symbol(&obj, "_bpf_helper_ext_0014"));
            assert_eq!(has_symbol(&obj, "__lddw_helper_map_val"), src == 2);
            assert_eq!(has_symbol(&obj, &name), !matches!(src, 1 | 2));
        }
    }
}

#[test]
fn resolved_bases_preserve_signed_offsets_and_literal_bits() {
    extern "C" fn base(src: u8, id: u32) -> u64 {
        (u64::from(src) << 32) + u64::from(id)
    }
    let opts = Options {
        resolve_lddw: Some(base),
        ..Default::default()
    };
    for src in 1..=6 {
        let b = program(src);
        let ir = emit_llvm_ir_with_options(&b, &opts).unwrap();
        let value = (src << 32) + if matches!(src, 2 | 6) { 5 } else { 7 };
        assert!(ir.contains(&format!("store i64 {value}, ptr %r1")));
        assert!(!ir.contains("__llvmbpf_pseudo_"));
        let obj = compile_aot_object(&b, 1, &opts).unwrap();
        for prefix in ["__llvmbpf_pseudo_", "__lddw_helper_"] {
            assert!(!obj.windows(prefix.len()).any(|w| w == prefix.as_bytes()));
        }
    }
    let ir = emit_llvm_ir_with_options(&program(0), &opts).unwrap();
    assert!(ir.contains("add i64 0, -8589934585"));
}

#[test]
fn rejects_invalid_bindings_and_bytecode() {
    let b = program(1);
    for entry in [
        "",
        "bad\nname",
        "0",
        "__llvmbpf_pseudo_map_fd_00000007",
        "_bpf_helper_ext_0014",
    ] {
        let opts = Options {
            entry: Some(entry),
            ..Default::default()
        };
        assert!(emit_llvm_ir_with_options(&b, &opts).is_none());
    }
    let opts = Options {
        helper_name: Some(&|_| Some("bad()".into())),
        ..Default::default()
    };
    assert!(compile_aot_object(&b, 1, &opts).is_err());
    assert!(compile_aot(&b, ARCH_RISCV64).is_err());
    assert!(compile_aot_object(&b, 0, &Options::default()).is_err());
    assert!(emit_llvm_ir_with_options(&b[..8], &Options::default()).is_none());
    let local = [0x0000_0001_0000_1085u64, 0x95, 0x95]
        .map(u64::to_le_bytes)
        .concat();
    assert!(emit_llvm_ir(&local).is_some());
    assert!(emit_llvm_ir_with_options(&local, &Options::default()).is_none());
}

#[test]
fn direct_stack_bounds_on_all_emission_paths() {
    for (op, regs, off, valid) in [
        (0x7a, 0x0a, -520i16, false),
        (0x61, 0xa0, -2, false),
        (0xdb, 0x0a, 0, false),
        (0x7a, 0x0a, -512, true),
        (0x72, 0x0a, -1, true),
    ] {
        let mut b = [0u8; 16];
        b[0] = op;
        b[1] = regs;
        b[2..4].copy_from_slice(&off.to_le_bytes());
        b[8] = 0x95;
        let options = Options::default();
        assert_eq!(emit_llvm_ir(&b).is_some(), valid);
        assert_eq!(emit_llvm_ir_with_options(&b, &options).is_some(), valid);
        for arch in [1, 2] {
            assert_eq!(compile_aot(&b, arch).is_ok(), valid);
            assert_eq!(compile_aot_object(&b, arch, &options).is_ok(), valid);
        }
    }
}
