use super::*;

const EXPECT_AAPCS64: bool = true;
const DATA: u64 = 0x5000_0000;
const W0_SENTINEL: u64 = 0x3f80_0000; // 1.0, distinct from all of the FP operands.
const INPUT: [u32; 6] = [0x0000_0000, 0x8000_0000, 0x3fc9_0fdb, 0xbfc9_0fdb, 0x8000_0000, 0];
const EXPECTED: [u32; 6] = [0x0000_0000, 0x8000_0000, 0x3f80_0000, 0xbf80_0000, 0x8000_0000, 0];

#[test]
#[ignore = "requires the owned Clang ELF from fixtures/arm_libm_sinf/probe.py"]
fn clang_owned_sinf_reads_and_returns_s0() {
    let elf = std::fs::read(std::env::var_os("A64_OWNED_SINF_ELF").unwrap()).unwrap();
    let dsos = [("libowned_sinf.so", elf.as_slice())];

    // The original GPR convention remains intact via the default and both
    // existing explicit GLES float modes. 1 fed through W0 yields sin(1).
    let mut legacy = BionicJniBridge::link(&dsos).unwrap();
    let mut clear = BionicJniBridge::link_with_aapcs64_gl_clear_color(&dsos).unwrap();
    let mut mixed =
        BionicJniBridge::link_with_aapcs64_gl_clear_color_and_tex_parameter_f(&dsos).unwrap();
    for control in [&mut legacy, &mut clear, &mut mixed] {
        let legacy_result = control.call(TrapId::LibmSinf.stub_addr(), &[W0_SENTINEL], 32).unwrap();
        assert_eq!(legacy_result.trap_calls, 1);
        assert!((legacy_result.x0 as u32).abs_diff(0x3f57_6aa4) <= 1);
    }
    let mut bridge = BionicJniBridge::link_with_aapcs64_sinf(&dsos).unwrap();
    bridge.memory_mut().map(DATA, 4096, Perms::READ_WRITE, &[]).unwrap();
    let entry = bridge.lookup_symbol("owned_sinf_bits").unwrap();
    let mut output = Vec::new();
    for bits in INPUT {
        bridge.memory_mut().write_u32(DATA, bits).unwrap();
        let call = bridge.call(entry, &[W0_SENTINEL, DATA], 256).unwrap();
        assert_eq!(call.trap_calls, 1);
        output.push(u32::try_from(call.x0).unwrap());
    }

    bridge.memory_mut().write_u32(DATA, INPUT[2]).unwrap();
    let twice_entry = bridge.lookup_symbol("owned_sinf_twice_bits").unwrap();
    let twice = bridge.call(twice_entry, &[W0_SENTINEL, DATA], 256).unwrap();
    assert_eq!(twice.trap_calls, 2);
    let twice_bits = u32::try_from(twice.x0).unwrap();

    if EXPECT_AAPCS64 {
        assert!(twice_bits.abs_diff(0x3f57_6aa4) <= 1);
        for (actual, expected) in output.iter().zip(EXPECTED) {
            // ±0 is bit-exact. A rounded f32 π/2 is within 1 ULP of ±1
            // for sinf; do not require a particular host libm approximation.
            if expected & 0x7fff_ffff == 0 {
                assert_eq!(*actual, expected);
            } else {
                assert!(actual.abs_diff(expected) <= 1);
            }
        }
    } else {
        // The existing GLES-only opt-in preserves S0 across the trap but does
        // not replace it with sinf's result. Prove this, not an absent FP bank.
        assert_eq!(output, INPUT);
        assert_eq!(twice_bits, INPUT[2]);
    }
    let (retired, native, fallback) = bridge.dbt_test_steps;
    assert!(retired > INPUT.len() as u64);
    if cfg!(all(windows, target_arch = "x86_64")) {
        assert!(native > 0);
        assert!(fallback < retired);
    } else {
        assert_eq!((native, fallback), (0, retired));
    }
    println!(
        "OWNED_SINF_PROOF {{\"sinf_opt_in\":{EXPECT_AAPCS64},\"input_bits\":{INPUT:?},         \"output_bits\":{output:?},\"twice_bits\":{twice_bits},\"retired\":{retired},\"native_entries\":{native},         \"interpreter_steps\":{fallback},\"plt_traps\":{}}}",
        INPUT.len() as u64 + twice.trap_calls,
    );

    // No change to an unrelated libm result or legacy GPR return convention.
    let cosf_control = bridge.call(TrapId::LibmCosf.stub_addr(), &[0], 32).unwrap();
    assert_eq!((cosf_control.x0, cosf_control.trap_calls), (0x3f80_0000, 1));

    if EXPECT_AAPCS64 {
        // The presence of a persistent S0 bank is not a GLES opt-in:
        // glClearColor must still receive red from the integer bit gateway.
        let mut gles = GuestGlesContext::new();
        gles.create_surface(1, 1).unwrap();
        bridge.attach_gles(gles);
        for (trap, args) in [
            (TrapId::GlClearColor, &[0x3f80_0000, 0, 0, 0x3f80_0000][..]),
            (TrapId::GlClear, &[0x4000][..]),
        ] {
            let result = bridge.call(trap.stub_addr(), args, 32).unwrap();
            assert_eq!((result.x0, result.trap_calls), (0, 1));
        }
        let mut pixels = GuestMemory::new();
        pixels.map(DATA, 4, Perms::READ_WRITE, &[]).unwrap();
        bridge.gles().unwrap().read_pixels_rgba8(&mut pixels, DATA, 1, 1).unwrap();
        assert_eq!(pixels.read_u32(DATA).unwrap().to_le_bytes(), [255, 0, 0, 255]);
        println!("OWNED_SINF_GLES_CONTROL [255, 0, 0, 255]");
    }
}
