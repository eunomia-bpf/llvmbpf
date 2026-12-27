use llvmbpf_compiler::{emit_llvm_ir, emit_llvm_ir_with_options, Options};

#[test]
fn large_ir_emission_sorts_and_deduplicates_declarations_and_local_calls() {
    // 1) 2,048 distinct lddw symbolic constants + duplicates and 2,048 distinct helper calls +
    //    duplicates in reverse order -> verifies sorting and deduplication in sort_dedup_decls.
    let mut decl_prog = Vec::with_capacity((2048 * 4 + 2048 * 2 + 1) * 8);
    for i in (1u64..=2048).rev() {
        let load = (i << 32) | 0x0000_0000_0000_1118u64; // lddw r1, src=1, imm_lo=i
        for _ in 0..2 {
            decl_prog.extend_from_slice(&load.to_le_bytes());
            decl_prog.extend_from_slice(&0u64.to_le_bytes());
        }
    }
    for i in (1u64..=2048).rev() {
        let call = (i << 32) | 0x0000_0000_0000_0085u64; // call helper #i
        decl_prog.extend_from_slice(&call.to_le_bytes());
        decl_prog.extend_from_slice(&call.to_le_bytes());
    }
    decl_prog.extend_from_slice(&0x95u64.to_le_bytes()); // exit

    let opts = Options {
        symbolic_constants: true,
        ..Default::default()
    };
    let ir1 = emit_llvm_ir_with_options(&decl_prog, &opts).expect("large decl IR emission failed");
    let decl_lines: Vec<&str> = ir1
        .lines()
        .filter(|l| {
            l.starts_with("@__llvmbpf_pseudo_map_fd_")
                || l.starts_with("declare i64 @_bpf_helper_ext_")
        })
        .collect();
    assert_eq!(decl_lines.len(), 4096);
    assert!(
        decl_lines.windows(2).all(|w| w[0] < w[1]),
        "declarations must be strictly sorted and deduplicated"
    );
    assert!(ir1.contains("@__llvmbpf_pseudo_map_fd_00000001"));
    assert!(ir1.contains("@__llvmbpf_pseudo_map_fd_00000800"));
    assert!(ir1.contains("_bpf_helper_ext_0001"));
    assert!(ir1.contains("_bpf_helper_ext_2048"));

    // 2) 1,024 distinct BPF-to-BPF local call targets invoked in reverse order with duplicates ->
    //    verifies sorting and deduplication in sort_dedup_usize.
    let mut local_prog = Vec::with_capacity((1024 * 3 + 1) * 8);
    let mut pc = 0i32;
    let first_sub = 1024 * 2 + 1;
    for k in (0i32..1024).rev() {
        let target = first_sub + k;
        for _ in 0..2 {
            let rel = (target - pc - 1) as u32 as u64;
            let call = (rel << 32) | 0x0000_0000_0000_1085u64; // call local (src=1)
            local_prog.extend_from_slice(&call.to_le_bytes());
            pc += 1;
        }
    }
    local_prog.extend_from_slice(&0x95u64.to_le_bytes()); // exit main
    for _ in 0..1024 {
        local_prog.extend_from_slice(&0x95u64.to_le_bytes()); // exit subfunc
    }

    let ir2 = emit_llvm_ir(&local_prog).expect("large local-call IR emission failed");
    let switch_pcs: Vec<usize> = ir2
        .lines()
        .filter_map(|l| {
            let rest = l.strip_prefix("i32 ")?;
            let (num, lbl) = rest.split_once(", label %b")?;
            assert_eq!(num, lbl);
            num.parse().ok()
        })
        .collect();
    assert_eq!(switch_pcs.len(), 1024);
    assert!(
        switch_pcs.windows(2).all(|w| w[0] < w[1]),
        "local call switch cases must be emitted in strictly increasing PC order without duplicates"
    );
    assert_eq!(switch_pcs[0], first_sub as usize);
    assert_eq!(switch_pcs[1023], (first_sub + 1023) as usize);
}

#[test]
fn emit_ir_rejects_invalid_and_empty_inputs() {
    assert!(emit_llvm_ir(&[]).is_none());
    assert!(emit_llvm_ir(&[0u8; 7]).is_none());
    let exit_only = [0x95u8, 0, 0, 0, 0, 0, 0, 0];
    let bad_entry = Options {
        entry: Some("bad name!"),
        ..Default::default()
    };
    assert!(emit_llvm_ir_with_options(&exit_only, &bad_entry).is_none());
}
