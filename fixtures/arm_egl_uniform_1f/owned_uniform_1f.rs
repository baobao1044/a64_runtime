use super::*;

const DATA: u64 = 0x5000_0000;
const W1_POISON: u64 = 0x3f40_0000;
const QUARTER: u32 = 0x3e80_0000;
const NEG_ZERO: u32 = 0x8000_0000;
const QNAN: u32 = 0x7fc0_0000;
const NEG_TWO_AND_HALF: u32 = 0xc020_0000;
const INVALID_OPERATION: u64 = 0x0502;

struct Guest {
    bridge: BionicJniBridge,
    traps: u64,
}

impl Guest {
    fn call(&mut self, symbol: &str, arguments: &[u64], traps: u64) -> u64 {
        let address = self.bridge.lookup_symbol(symbol).unwrap();
        let output = self.bridge.call(address, arguments, 2500).unwrap();
        assert_eq!(output.trap_calls, traps, "{symbol}");
        self.traps += traps;
        output.x0
    }

    fn bits(&self, program: u64, name: &str) -> Option<u32> {
        let backend = self.bridge.gl_prog_map[&(program as u32)];
        self.bridge.gles().unwrap().uniform_1f_bits_for_test(backend, name)
    }

    fn set(&mut self, location: i32, fp: u32) {
        self.bridge.memory_mut().write_u32(DATA, fp).unwrap();
        self.call("owned_set_scalar", &[u64::from(location as u32), W1_POISON, DATA], 1);
    }

    fn error(&mut self, code: u64) {
        assert_eq!(self.call("owned_gl_error", &[], 1), code);
    }

    fn bind(&mut self, program: u64) {
        self.call("owned_use", &[program], 1);
        self.error(0);
    }
}

#[test]
#[ignore = "requires owned compiled AArch64 ELF from fixtures/arm_egl_uniform_1f/probe.py"]
fn owned_gl_uniform_1f_uses_w0_and_s0_for_scalar_software_state() {
    let elf = std::fs::read(std::env::var_os("A64_OWNED_UNIFORM_1F_ELF").unwrap()).unwrap();
    let dsos = [("libowned_uniform.so", elf.as_slice())];
    for other in [
        BionicJniBridge::link(&dsos),
        BionicJniBridge::link_with_aapcs64_gl_clear_color(&dsos),
        BionicJniBridge::link_with_aapcs64_gl_clear_color_and_tex_parameter_f(&dsos),
        BionicJniBridge::link_with_aapcs64_sinf(&dsos),
    ] {
        assert!(matches!(other,
            Err(BridgeError::Dynlink(DynlinkError::UnresolvedSymbol { name, .. }))
                if name == "glUniform1f"));
    }
    assert!(!BionicJniBridge::bionic_imports().contains_key("glUniform1f"));

    let mut guest = Guest {
        bridge: BionicJniBridge::link_with_aapcs64_gl_uniform_1f(&dsos).unwrap(),
        traps: 0,
    };
    guest.bridge.memory_mut().map(DATA, 4096, Perms::READ_WRITE, &[]).unwrap();
    assert_eq!(guest.call("owned_make_current", &[], 6), 1);
    assert_eq!(guest.bridge.gles().unwrap().backend_kind(), RenderBackendKind::Software);
    assert_eq!(guest.call("owned_uniform_lookup", &[], 1), 0); // PLT only.
    guest.set(1, QUARTER);
    guest.error(INVALID_OPERATION);
    guest.set(-1, QUARTER);
    guest.error(INVALID_OPERATION);

    let a = guest.call("owned_program", &[], 10);
    let b = guest.call("owned_program", &[], 10);
    assert_ne!(a, b);
    let loc = guest.call("owned_location", &[a, 0], 1) as i32;
    let wrong_type = guest.call("owned_location", &[a, 1], 1) as i32;
    let array_of_one = guest.call("owned_location", &[a, 2], 1) as i32;
    assert_eq!([loc, wrong_type, array_of_one], [1, 0, 2]);
    let missing = guest.call("owned_location", &[a, 3], 1) as i32;
    assert_eq!(missing, -1);
    assert_eq!(guest.call("owned_location", &[b, 0], 1) as i32, loc);

    guest.bind(a);
    assert_eq!(guest.bits(a, "u_scale"), None);
    guest.set(loc, QUARTER);
    guest.error(0);
    let initial_scalar = guest.bits(a, "u_scale").unwrap();
    assert_eq!(initial_scalar, QUARTER);
    assert_eq!(guest.bits(b, "u_scale"), None);
    for (bad_loc, fp) in [(loc, QNAN), (wrong_type, QUARTER), (array_of_one, QUARTER), (-2, QUARTER), (99, QUARTER)] {
        guest.set(bad_loc, fp);
        guest.set(missing, QNAN); // Does not disturb a pending error or uniform.
        guest.error(INVALID_OPERATION);
        guest.error(0);
        assert_eq!(guest.bits(a, "u_scale"), Some(QUARTER));
        assert_eq!(guest.bits(a, "u_count"), None);
        assert_eq!(guest.bits(a, "u_array[0]"), None);
    }
    guest.set(missing, NEG_TWO_AND_HALF);
    guest.error(0);

    guest.bind(b);
    guest.set(loc, NEG_ZERO);
    guest.error(0);
    let second_scalar = guest.bits(b, "u_scale").unwrap();
    assert_eq!(second_scalar, NEG_ZERO);
    assert_eq!(guest.bits(a, "u_scale"), Some(QUARTER));
    guest.bind(a);
    guest.call("owned_relink", &[a], 1);
    assert_eq!(guest.bits(a, "u_scale"), None);
    guest.set(loc, NEG_TWO_AND_HALF);
    guest.error(INVALID_OPERATION);
    assert_eq!(guest.bits(a, "u_scale"), None);
    guest.bind(a); // Explicitly bind the new executable.
    assert_eq!(guest.call("owned_location", &[a, 0], 1) as i32, loc);
    guest.set(loc, NEG_TWO_AND_HALF);
    guest.error(0);
    let relink_scalar = guest.bits(a, "u_scale").unwrap();
    assert_eq!(relink_scalar, NEG_TWO_AND_HALF);
    assert_eq!(guest.bits(b, "u_scale"), Some(NEG_ZERO));

    guest.call("owned_delete", &[a], 1);
    guest.set(loc, QUARTER);
    guest.error(INVALID_OPERATION);
    assert_eq!(guest.bits(b, "u_scale"), Some(NEG_ZERO));

    let (instructions, native, fallback) = guest.bridge.dbt_test_steps;
    assert!(instructions > guest.traps);
    if cfg!(all(windows, target_arch = "x86_64")) {
        assert!(native > 0 && fallback < instructions);
    } else {
        assert_eq!((native, fallback), (0, instructions));
    }
    println!(concat!(
        "OWNED_UNIFORM_PROOF {{\"backend\":\"software\",\"pixel_tested\":false,",
        "\"initial_scalar_bits\":{},\"second_program_bits\":{},\"relinked_scalar_bits\":{},",
        "\"invalid_calls_unchanged\":true,\"legacy_remains_unresolved\":true,\"retired\":{},",
        "\"native_entries\":{},\"interpreter_steps\":{},\"traps\":{}}}"
    ), initial_scalar, second_scalar, relink_scalar, instructions, native, fallback, guest.traps);
}
