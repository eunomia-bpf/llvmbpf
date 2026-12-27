#![forbid(unsafe_code)]
use crate::decode_program;
use crate::ir_emit::{emit_ir_with, EmitConfig, IrHost};
use alloc::vec::Vec;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ArchKind {
    X86_64,
    AArch64,
    RiscV64,
}

pub const ARCH_RISCV64_ID: u16 = 3;

pub fn select_arch(arch: u16, standalone: bool) -> Option<ArchKind> {
    match arch {
        1 => Some(ArchKind::X86_64),
        2 => Some(ArchKind::AArch64),
        ARCH_RISCV64_ID if standalone => Some(ArchKind::RiscV64),
        _ => None,
    }
}

pub fn valid_c_emit_args(p_non_null: bool, out_non_null: bool, len: usize) -> bool {
    p_non_null && out_non_null && len <= 8_000_000
}

pub fn valid_c_compile_aot_arch(arch: u16) -> bool {
    arch != 0
}

fn push_u32_le(out: &mut Vec<u8>, v: u32) {
    let b = v.to_le_bytes();
    out.push(b[0]);
    out.push(b[1]);
    out.push(b[2]);
    out.push(b[3]);
}

pub fn build_vbpf_image(arch: u16, helpers: u32, slots: u32, code: &[u8]) -> Option<Vec<u8>> {
    if arch != 1 && arch != 2 {
        return None;
    }
    if code.len() > u32::MAX as usize {
        return None;
    }
    let size = code.len() as u32;
    let arch_b = arch.to_le_bytes();
    let prefix = [b'V', b'B', b'P', b'F', 1, 0, arch_b[0], arch_b[1]];
    let mut image = Vec::new();
    let mut h = 0;
    while h < prefix.len() {
        image.push(prefix[h]);
        h += 1;
    }
    push_u32_le(&mut image, 0);
    push_u32_le(&mut image, size);
    push_u32_le(&mut image, helpers);
    push_u32_le(&mut image, slots);
    push_u32_le(&mut image, 0);
    push_u32_le(&mut image, 0);
    let mut i = 0;
    while i < code.len() {
        image.push(code[i]);
        i += 1;
    }
    Some(image)
}

pub trait CompilerOs {
    fn write_ir(&mut self, ir: &[u8]) -> bool;
    fn run_llc(&mut self, arch: ArchKind) -> bool;
    fn write_linker_script(&mut self) -> bool;
    fn run_lld(&mut self) -> bool;
    fn check_no_relocs(&mut self) -> bool;
    fn run_objcopy(&mut self) -> bool;
    fn read_code(&mut self) -> Option<Vec<u8>>;
    fn cleanup_dir(&mut self) -> bool;
}

pub fn run_aot_pipeline<O: CompilerOs>(
    os: &mut O,
    arch: u16,
    arch_kind: ArchKind,
    helpers: u32,
    slots: u32,
    ir: &[u8],
) -> Option<Vec<u8>> {
    let image = if os.write_ir(ir)
        && os.run_llc(arch_kind)
        && os.write_linker_script()
        && os.run_lld()
        && os.check_no_relocs()
        && os.run_objcopy()
    {
        match os.read_code() {
            Some(code) => build_vbpf_image(arch, helpers, slots, &code),
            None => None,
        }
    } else {
        None
    };
    let cleaned = os.cleanup_dir();
    if cleaned {
        image
    } else {
        None
    }
}

pub trait LlvmBackend {
    type Target;
    type Ctx;
    type Module;
    type Machine;
    fn get_target(&mut self, arch: ArchKind) -> Option<Self::Target>;
    fn create_ctx(&mut self) -> Option<Self::Ctx>;
    fn parse_ir(&mut self, ctx: &Self::Ctx, ir: &[u8]) -> Option<Self::Module>;
    fn set_target(&mut self, module: &Self::Module, arch: ArchKind);
    fn create_machine(
        &mut self,
        target: &Self::Target,
        arch: ArchKind,
        opt_level: i32,
        reloc_mode: i32,
        code_model: i32,
    ) -> Option<Self::Machine>;
    fn emit_obj(&mut self, machine: &Self::Machine, module: &Self::Module) -> Option<Vec<u8>>;
    fn dispose_machine(&mut self, machine: Self::Machine);
    fn dispose_module(&mut self, module: Self::Module);
    fn dispose_ctx(&mut self, ctx: Self::Ctx);
}

pub fn emit_object_with<L: LlvmBackend>(
    llvm: &mut L,
    arch: ArchKind,
    ir: &[u8],
) -> Option<Vec<u8>> {
    let target = llvm.get_target(arch)?;
    let ctx = llvm.create_ctx()?;
    let module = match llvm.parse_ir(&ctx, ir) {
        Some(m) => m,
        None => {
            llvm.dispose_ctx(ctx);
            return None;
        }
    };
    llvm.set_target(&module, arch);
    let code_model = match arch {
        ArchKind::X86_64 => 6,
        ArchKind::AArch64 | ArchKind::RiscV64 => 0,
    };
    let result = match llvm.create_machine(&target, arch, 3, 1, code_model) {
        None => None,
        Some(machine) => {
            let obj = llvm.emit_obj(&machine, &module);
            llvm.dispose_machine(machine);
            obj
        }
    };
    llvm.dispose_module(module);
    llvm.dispose_ctx(ctx);
    result
}

pub trait DlProbe {
    type Handle;
    fn open_candidate(&mut self, idx: usize) -> Option<Self::Handle>;
    fn has_opaque_pointers(&mut self, handle: &Self::Handle) -> bool;
    fn close_handle(&mut self, handle: Self::Handle);
}

pub fn probe_llvm_library<D: DlProbe>(dl: &mut D, candidate_count: usize) -> Option<D::Handle> {
    let mut i = 0;
    let mut found = None;
    while found.is_none() && i < candidate_count {
        if let Some(h) = dl.open_candidate(i) {
            if dl.has_opaque_pointers(&h) {
                found = Some(h);
            } else {
                dl.close_handle(h);
            }
        }
        i += 1;
    }
    found
}

pub fn compile_plan<H: IrHost>(
    host: &mut H,
    bytes: &[u8],
    entry: &[u8],
    arch: u16,
    cfg: EmitConfig,
) -> Option<(ArchKind, u32, u32, Vec<u8>)> {
    let arch_kind = select_arch(arch, cfg.standalone)?;
    let m = decode_program(bytes)?;
    let helpers = m.helpers;
    let slots = m.slots.len() as u32;
    let ir = emit_ir_with(host, m, bytes, entry, cfg)?;
    Some((arch_kind, helpers, slots, ir))
}
