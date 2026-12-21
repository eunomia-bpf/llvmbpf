use llvmbpf::{Error, HelperEntry, LddwHandlers, LlvmBpfVm};

type Inst = [u8; 8];
const EXIT: Inst = [0x95, 0, 0, 0, 0, 0, 0, 0];
const RETURN_42: Inst = [0xb7, 0, 0, 0, 42, 0, 0, 0];
const LDDW: Inst = [0x18, 0, 0, 0, 0, 0, 0, 0];
const HIGH: Inst = [0; 8];

#[test]
fn aot_round_trip_with_independent_owners() -> Result<(), Error> {
    let object = {
        let mut vm = LlvmBpfVm::new()?;
        vm.load_code(&[RETURN_42, EXIT].concat())?;
        vm.compile_aot()?
    };
    assert!(object.starts_with(b"\x7fELF"));
    let mut vm = LlvmBpfVm::new()?;
    // SAFETY: unmodified host object produced above, returns a constant.
    unsafe {
        vm.load_aot_object(&object)?;
        drop(object);
        assert_eq!(vm.exec(&mut [])?, 42);
    }
    Ok(())
}

#[test]
fn jit_memory_and_drop() -> Result<(), Error> {
    for _ in 0..8 {
        let mut vm = LlvmBpfVm::new()?;
        let load_byte = [0x71, 0x10, 0, 0, 0, 0, 0, 0];
        vm.load_code(&[load_byte, EXIT].concat())?;
        vm.compile()?;
        assert!(vm.load_code(&[RETURN_42, EXIT].concat()).is_err());
        // SAFETY: only the first byte of the nonempty context is read.
        unsafe {
            assert_eq!(vm.exec(&mut [37])?, 37);
            assert_eq!(vm.exec(&mut [9])?, 9);
        }
    }
    Ok(())
}

#[test]
fn local_call_at_pc_zero() -> Result<(), Error> {
    let mut vm = LlvmBpfVm::new()?;
    let call = [0x85, 0x10, 0, 0, 1, 0, 0, 0];
    vm.load_code(&[call, EXIT, RETURN_42, EXIT].concat())?;
    vm.compile()?;
    // SAFETY: one local call, no memory access, returns a constant.
    assert_eq!(unsafe { vm.exec(&mut [])? }, 42);
    Ok(())
}

extern "C" fn add(a: u64, b: u64, _: u64, _: u64, _: u64) -> u64 {
    a.wrapping_add(b)
}

fn helper(index: u32) -> HelperEntry<'static> {
    HelperEntry {
        index,
        name: c"add",
        function: add,
    }
}

#[test]
fn helper_symbol_is_resolved_by_the_loading_vm() -> Result<(), Error> {
    let mut vm = LlvmBpfVm::new()?;
    let mut code: Vec<_> = (1..=5)
        .map(|reg| [0xb7, reg, 0, 0, 20 + reg, 0, 0, 0])
        .collect();
    code.extend([[0x85, 0, 0, 0, 7, 0, 0, 0], EXIT]);
    vm.load_code(&code.concat())?;
    assert!(vm.compile_aot().unwrap_err().message.contains("Ext func"));
    assert!(vm.register_external_function(helper(u32::MAX)).is_err());
    vm.register_external_function(helper(7))?;
    assert!(vm.register_external_function(helper(7)).is_err());
    let object = vm.compile_aot()?;
    let mut runtime = LlvmBpfVm::new()?;
    runtime.register_external_function(helper(7))?;
    // SAFETY: initialized integer arguments, pure helper, no memory accesses.
    unsafe {
        runtime.load_aot_object(&object)?;
        assert_eq!(runtime.exec(&mut [])?, 43);
        assert!(vm.exec(&mut []).is_err()); // Emitting an object does not link it.
        vm.compile()?;
        assert_eq!(vm.exec(&mut [])?, 43);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn exec_leaves_errno_to_helpers() -> Result<(), Error> {
    unsafe extern "C" {
        fn __errno_location() -> *mut i32;
    }
    const EAGAIN: i32 = 11;

    extern "C" fn set_errno(_: u64, len: u64, _: u64, _: u64, _: u64) -> u64 {
        if len != 0 {
            // SAFETY: errno belongs to the calling thread.
            unsafe { *__errno_location() = EAGAIN };
        }
        len
    }

    let mut code: Vec<_> = (3..=5).map(|reg| [0xb7, reg, 0, 0, 0, 0, 0, 0]).collect();
    code.extend([[0x85, 0, 0, 0, 7, 0, 0, 0], EXIT]);
    for aot in [false, true] {
        let mut vm = LlvmBpfVm::new()?;
        vm.register_external_function(HelperEntry {
            index: 7,
            name: c"set_errno",
            function: set_errno,
        })?;
        vm.load_code(&code.concat())?;
        // SAFETY: the program calls only set_errno, which reads the length
        // without accessing memory. The errno pointer stays on this thread.
        unsafe {
            let errno = __errno_location();
            *errno = 123;
            let err = vm.exec(&mut []).unwrap_err();
            assert_eq!(*errno, 123);
            assert_eq!(err.code, -22); // -EINVAL
            if aot {
                let object = vm.compile_aot()?;
                vm.load_aot_object(&object)?;
            } else {
                vm.compile()?;
            }
            *errno = 123;
            let result = vm.exec(&mut [])?;
            assert_eq!(*errno, 123);
            assert_eq!(result, 0);
            *errno = 123;
            let result = vm.exec(&mut [0])?;
            assert_eq!(*errno, EAGAIN);
            assert_eq!(result, 1);
        }
    }
    Ok(())
}

#[test]
fn lddw_map_handle_and_value_relocation() -> Result<(), Error> {
    extern "C" fn by_fd(fd: u32) -> u64 {
        u64::from(fd) + 10
    }
    extern "C" fn value(handle: u64) -> u64 {
        handle.wrapping_mul(3)
    }
    let handlers = LddwHandlers {
        map_by_fd: Some(by_fd),
        map_val: Some(value),
        ..Default::default()
    };
    let mut vm = LlvmBpfVm::new()?;
    let map = [0x18, 0x20, 0, 0, 3, 0, 0, 0];
    let offset = [0, 0, 0, 0, 2, 0, 0, 0];
    vm.load_code(&[map, offset, EXIT].concat())?;
    assert!(vm.compile_aot().unwrap_err().message.contains("map_val"));
    vm.set_lddw_handlers(handlers)?;
    let object = vm.compile_aot()?;
    let mut runtime = LlvmBpfVm::new()?;
    runtime.set_lddw_handlers(handlers)?;
    // SAFETY: callbacks return integers and the program never dereferences them.
    unsafe {
        runtime.load_aot_object(&object)?;
        assert_eq!(runtime.exec(&mut [])?, 41);
        vm.compile()?;
        assert_eq!(vm.exec(&mut [])?, 41);
    }
    Ok(())
}

#[test]
fn malformed_programs_are_rejected_before_compilation() -> Result<(), Error> {
    let mut vm = LlvmBpfVm::new()?;
    vm.load_code(&[RETURN_42, EXIT].concat())?;
    let jump = |off: i16| {
        let [lo, hi] = off.to_le_bytes();
        [0x05, 0, lo, hi, 0, 0, 0, 0]
    };
    #[repr(align(8))]
    struct Aligned([u8; 17]);
    let mut unaligned = Aligned([0; 17]);
    unaligned.0[1..].copy_from_slice(&[RETURN_42, EXIT].concat());
    assert!(vm.load_code(&unaligned.0[1..]).is_err());
    for code in [
        vec![],
        vec![0; 7],
        vec![0; 8 * 1_000_001],
        vec![0; 8],
        [RETURN_42].concat(),
        [[0xff, 0, 0, 0, 0, 0, 0, 0], EXIT].concat(),
        [[0xb7, 11, 0, 0, 1, 0, 0, 0], EXIT].concat(),
        [LDDW].concat(),
        [LDDW, RETURN_42, EXIT].concat(),
        [[0x18, 0x70, 0, 0, 0, 0, 0, 0], HIGH, EXIT].concat(),
        [[0x18, 0x40, 0, 0, 16, 0, 0, 0], HIGH, EXIT].concat(),
        [jump(-2), EXIT].concat(),
        [jump(1), EXIT].concat(),
        [jump(1), LDDW, HIGH, EXIT].concat(),
        [LDDW, HIGH, jump(-2), EXIT].concat(),
        [[0x15, 0, 2, 0, 0, 0, 0, 0], EXIT].concat(),
        [[0x06, 0, 0, 0, 0, 0, 0, 0x80], EXIT].concat(),
        [[0x85, 0x10, 0, 0, 1, 0, 0, 0], LDDW, HIGH, EXIT].concat(),
        [[0x85, 0x10, 0, 0, 0xff, 0xff, 0xff, 0xff]].concat(),
    ] {
        let error = vm.load_code(&code).unwrap_err();
        assert!(error.code < 0 && !error.message.is_empty());
    }
    // Failed loads preserve the previous valid input.
    assert!(vm.compile_aot()?.starts_with(b"\x7fELF"));
    Ok(())
}
