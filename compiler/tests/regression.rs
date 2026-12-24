use std::time::Instant;

use llvmbpf_compiler::{emit_llvm_ir, emit_llvm_ir_with_options, Options};

#[test]
fn large_ir_emission_is_not_quadratic() {
    // 1) 2,048 distinct lddw symbolic constants + 2,048 distinct helper calls -> 4,096 distinct decls
    //    (exercises O(n log n) in-place heapsort + dedup in sort_dedup_decls).
    let mut decl_prog = Vec::with_capacity((2048 * 2 + 2048 + 1) * 8);
    for i in 1u64..=2048 {
        let load = (i << 32) | 0x0000_0000_0000_1118u64; // lddw r1, src=1, imm_lo=i
        decl_prog.extend_from_slice(&load.to_le_bytes());
        decl_prog.extend_from_slice(&0u64.to_le_bytes());
    }
    for i in 1u64..=2048 {
        let call = (i << 32) | 0x0000_0000_0000_0085u64; // call helper #i
        decl_prog.extend_from_slice(&call.to_le_bytes());
    }
    decl_prog.extend_from_slice(&0x95u64.to_le_bytes()); // exit

    let opts = Options {
        symbolic_constants: true,
        ..Default::default()
    };
    let t0 = Instant::now();
    let ir1 = emit_llvm_ir_with_options(&decl_prog, &opts).expect("large decl IR emission failed");
    let dt1 = t0.elapsed().as_secs_f64();
    assert!(ir1.contains("_bpf_helper_ext_2048"));
    assert!(
        dt1 < 2.0,
        "4096-decl IR emission took {dt1:.3}s; expected O(n log n) < 2s"
    );

    // 2) 1,024 distinct BPF-to-BPF local call targets (exercises O(n log n) sort_dedup_usize).
    let mut local_prog = Vec::with_capacity((1024 * 2 + 1) * 8);
    for k in 0i32..1024 {
        let target = 1025 + k;
        let rel = (target - k - 1) as u32 as u64;
        let call = (rel << 32) | 0x0000_0000_0000_1085u64; // call local (src=1)
        local_prog.extend_from_slice(&call.to_le_bytes());
    }
    local_prog.extend_from_slice(&0x95u64.to_le_bytes()); // exit main
    for _ in 0..1024 {
        local_prog.extend_from_slice(&0x95u64.to_le_bytes()); // exit subfunc
    }

    let t1 = Instant::now();
    let ir2 = emit_llvm_ir(&local_prog).expect("large local-call IR emission failed");
    let dt2 = t1.elapsed().as_secs_f64();
    assert!(ir2.contains("define internal"));
    assert!(
        dt2 < 2.0,
        "1024-local-call IR emission took {dt2:.3}s; expected O(n log n) < 2s"
    );
    eprintln!("O(n log n) scale regression: 4096 decls={dt1:.3}s, 1024 local calls={dt2:.3}s");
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
