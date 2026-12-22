use super::*;

// The test driver substitutes only this selector and the other marked line
// when including this unit-test observer in a disposable candidate checkout.
const EXPECT_FP_RESULT: bool = false;
const DATA: u64 = 0x5000_0000;
const W0: u64 = 0x4150_0000; // 13.0, unrelated to S0
const W1: u64 = 0x40c0_0000; // 6.0, unrelated to S1
const LEGACY: u64 = 0x3f80_0000; // exact 13 - 2*6

// Exact binary fractions, positive/negative operands and signed zero.
const CASES: [(f32, f32, f32); 10] = [
    (11.5, 4., 3.5), (11.5, 3., 2.5), (10.5, 4., 2.5),
    (-11.5, 4., -3.5), (11.5, -4., 3.5),
    (-8., 4., -0.), (8., -4., 0.), (-0., 7., -0.), (0., 7., 0.),
    (3.25, 8., 3.25),
];
const CHAIN: [f32; 3] = [15.5, 4., 2.]; // (15.5 % 4.0) % 2.0 = 1.5

#[test]
#[ignore = "requires the owned compiled AArch64 fmodf PLT caller"]
fn real_owned_fmodf_plt_two_fp_inputs_and_return() {
    let elf = std::fs::read(std::env::var_os("A64_OWNED_FMODF_ELF").unwrap()).unwrap();
    assert!(elf.len() <= 32 * 1024);
    let dsos = [("libowned_fmodf.so", elf.as_slice())];

    // Only a real existing legacy GPR branch, including with the previously
    // opt-in FP banks; don't pretend the default engine can run FP code.
    let mut legacy = BionicJniBridge::link(&dsos).unwrap();
    let mut sinf = BionicJniBridge::link_with_aapcs64_sinf(&dsos).unwrap();
    let mut gles = BionicJniBridge::link_with_aapcs64_gl_clear_color_and_tex_parameter_f(&dsos).unwrap();
    for control in [&mut legacy, &mut sinf, &mut gles] {
        let result = control.call(TrapId::LibmFmodf.stub_addr(), &[W0, W1], 32).unwrap();
        assert_eq!((result.x0, result.trap_calls), (LEGACY, 1));
    }
    for control in [&mut sinf, &mut gles] {
        control.memory_mut().map(DATA, 4096, Perms::READ_WRITE, &[]).unwrap();
        control.memory_mut().write_u32(DATA, CASES[0].0.to_bits()).unwrap();
        control.memory_mut().write_u32(DATA + 4, CASES[0].1.to_bits()).unwrap();
        let entry = control.lookup_symbol("owned_fmod_bits").unwrap();
        let result = control.call(entry, &[W0, W1, DATA], 128).unwrap();
        assert_eq!((result.x0, result.trap_calls), (u64::from(CASES[0].0.to_bits()), 1));
    }

    let mut bridge = BionicJniBridge::link_with_aapcs64_sinf(&dsos).unwrap(); // selected production mode
    bridge.memory_mut().map(DATA, 4096, Perms::READ_WRITE, &[]).unwrap();
    let first = bridge.lookup_symbol("owned_fmod_bits").unwrap();
    let again = bridge.lookup_symbol("owned_fmod_twice_bits").unwrap();
    let mut inputs = Vec::new();
    let mut actual = Vec::new();
    let mut oracle = Vec::new();
    let mut traps = 0;
    let mut sum = 0;
    for (x, y, want) in CASES {
        let bits = [x.to_bits(), y.to_bits()];
        inputs.push(bits);
        oracle.push(want.to_bits());
        for (i, value) in bits.into_iter().enumerate() {
            bridge.memory_mut().write_u32(DATA + 4 * i as u64, value).unwrap();
        }
        let result = bridge.call(first, &[W0, W1, DATA], 128).unwrap();
        assert_eq!(result.trap_calls, 1);
        actual.push(u32::try_from(result.x0).unwrap());
        traps += result.trap_calls;
        sum += result.instructions;
    }
    for (i, value) in CHAIN.iter().enumerate() {
        bridge.memory_mut().write_u32(DATA + 4 * i as u64, value.to_bits()).unwrap();
    }
    let again = bridge.call(again, &[W0, W1, DATA], 128).unwrap();
    assert_eq!(again.trap_calls, 2);
    if EXPECT_FP_RESULT {
        assert_eq!(actual, oracle);
        assert_eq!(again.x0, u64::from(1.5f32.to_bits()));
    } else {
        assert_eq!(actual, inputs.iter().map(|bits| bits[0]).collect::<Vec<_>>());
        assert_ne!(actual, oracle);
        assert_eq!(again.x0, u64::from(CHAIN[0].to_bits()));
    }
    let (retired, native, fallback) = bridge.dbt_test_steps;
    assert_eq!(retired, sum + again.instructions);
    #[cfg(all(windows, target_arch = "x86_64"))]
    assert!(native > 0 && fallback < retired, "{native} {fallback} {retired}");
    #[cfg(not(all(windows, target_arch = "x86_64")))]
    assert_eq!((native, fallback), (0, retired));
    if EXPECT_FP_RESULT {
        let old_sinf = bridge.call(TrapId::LibmSinf.stub_addr(), &[0x3f80_0000], 32).unwrap();
        assert_eq!(old_sinf.trap_calls, 1);
        assert!((old_sinf.x0 as u32).abs_diff(0x3f57_6aa4) <= 1);
        let mut gl = GuestGlesContext::new();
        gl.create_surface(1, 1).unwrap();
        bridge.attach_gles(gl);
        for (entry, args) in [
            (TrapId::GlClearColor, &[0x3f80_0000, 0, 0, 0x3f80_0000][..]),
            (TrapId::GlClear, &[0x4000][..]),
        ] {
            let r = bridge.call(entry.stub_addr(), args, 32).unwrap();
            assert_eq!((r.x0, r.trap_calls), (0, 1));
        }
        let mut memory = GuestMemory::new();
        memory.map(DATA, 4, Perms::READ_WRITE, &[]).unwrap();
        bridge.gles().unwrap().read_pixels_rgba8(&mut memory, DATA, 1, 1).unwrap();
        assert_eq!(memory.read_u32(DATA).unwrap().to_le_bytes(), [255, 0, 0, 255]);
        println!("OWNED_FMODF_UNRELATED_LEGACY_SINF_AND_GLES [255, 0, 0, 255]");
    }
    println!(
        "OWNED_FMODF_PROOF {{\"opt_in\":{EXPECT_FP_RESULT},\"inputs_bits\":{inputs:?},\"actual_bits\":{actual:?},\"oracle_bits\":{oracle:?},\"chain_input_bits\":{:?},\"chain_output_bits\":{},\"chain_oracle_bits\":{},\"w0_w1_bits\":[{W0},{W1}],\"legacy_w0_bits\":{LEGACY},\"retired\":{retired},\"native_entries\":{native},\"interpreter_steps\":{fallback},\"plt_traps\":{}}}",
        CHAIN.map(f32::to_bits), again.x0, 1.5f32.to_bits(), traps + again.trap_calls,
    );
}
