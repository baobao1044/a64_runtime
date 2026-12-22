//! Compiled C invokes the actual modeled texture bridge; observe retained state.
use super::*;
use crate::guest_gles_bridge::{RenderBackendKind, GL_TEXTURE_MAX_LOD, GL_TEXTURE_MIN_LOD};

const DATA: u64 = 0x5000_0000;
const PIXEL: u64 = DATA;
const FLOAT: u64 = DATA + 8;
const TWO_D: u32 = 0x0de1;
const CUBEMAP: u32 = 0x8513;
const INITIAL: [f32; 2] = [-1000.0, 1000.0];
const QNAN: u32 = 0x7fc0_0000;
const INVALID_OPERATION: u64 = 0x0502;

struct Guest {
    bridge: BionicJniBridge,
    traps: u64,
}

impl Guest {
    fn new(elf: &[u8], mode: GlesFloatAbi) -> Self {
        let dsos = [("libownedtex.so", elf)];
        let mut bridge = match mode {
            GlesFloatAbi::Legacy => BionicJniBridge::link(&dsos),
            GlesFloatAbi::ClearColor => BionicJniBridge::link_with_aapcs64_gl_clear_color(&dsos),
            GlesFloatAbi::ClearColorAndTexParameterF => {
                BionicJniBridge::link_with_aapcs64_gl_clear_color_and_tex_parameter_f(&dsos)
            }
        }.unwrap();
        bridge.memory_mut().map(DATA, 4096, Perms::READ_WRITE, &[]).unwrap();
        bridge.memory_mut().write(PIXEL, &[0x34, 0x67, 0x89, 0xff]).unwrap();
        Self { bridge, traps: 0 }
    }

    fn call(&mut self, name: &str, args: &[u64], traps: u64) -> u64 {
        let entry = self.bridge.lookup_symbol(name).unwrap();
        let outcome = self.bridge.call(entry, args, 256).unwrap();
        assert_eq!(outcome.trap_calls, traps, "{name}");
        self.traps += traps;
        outcome.x0
    }

    fn upload(&mut self) -> u64 {
        let name = self.call("fixture_create_texture", &[PIXEL], 3);
        assert_ne!(name, 0);
        assert_eq!(self.call("fixture_take_error", &[], 1), 0);
        assert_eq!(self.lod(name), INITIAL);
        let gles = self.bridge.gles().unwrap();
        assert_eq!(gles.backend_kind(), RenderBackendKind::Software);
        assert!(gles.angle_info().is_none());
        name
    }

    fn lod(&self, name: u64) -> [f32; 2] {
        let handle = self.bridge.gl_tex_map[&(name as u32)];
        self.bridge.gles().unwrap().texture_lod_bounds(handle).unwrap()
    }

    fn bind(&mut self, name: u64) {
        assert_eq!(self.call("fixture_bind_texture", &[name], 1), 0);
    }

    fn set(&mut self, target: u32, pname: u32, gpr_bits: u32, fp_bits: u32) -> u64 {
        self.bridge.memory_mut().write_u32(FLOAT, fp_bits).unwrap();
        assert_eq!(self.call("fixture_set_lod", &[
            u64::from(target), u64::from(pname), u64::from(gpr_bits), FLOAT,
        ], 1), 0);
        self.call("fixture_take_error", &[], 1)
    }

    fn set_vec(&mut self, pname: u32, param: f32) {
        self.bridge.memory_mut().write_u32(FLOAT, param.to_bits()).unwrap();
        assert_eq!(self.call("fixture_set_lod_vector", &[u64::from(pname), FLOAT], 1), 0);
        assert_eq!(self.call("fixture_take_error", &[], 1), 0);
    }

    fn dbt_counts(&self) -> [u64; 4] {
        let (retired, native, fallback) = self.bridge.dbt_test_steps;
        assert!(retired >= self.traps && self.traps > 0);
        if cfg!(all(windows, target_arch = "x86_64")) {
            assert!(native > 0);
        } else {
            assert_eq!((native, fallback), (0, retired));
        }
        [retired, native, fallback, self.traps]
    }
}

#[test]
#[ignore = "compile owned freestanding AArch64 C with fixtures/arm_egl_tex_parameter_f/probe.py"]
fn clang_guest_tex_parameter_f_uses_separate_register_banks() {
    let elf = std::fs::read(std::env::var_os("A64_OWNED_TEX_PARAMETER_F_ELF").unwrap()).unwrap();
    let mut legacy = Guest::new(&elf, GlesFloatAbi::Legacy);
    let mut clear_only = Guest::new(&elf, GlesFloatAbi::ClearColor);
    let mut mixed = Guest::new(&elf, GlesFloatAbi::ClearColorAndTexParameterF);
    let bad_binding = mixed.set(TWO_D, GL_TEXTURE_MIN_LOD, 0, 0);
    assert_eq!(bad_binding, INVALID_OPERATION);
    let (l, c, a) = (legacy.upload(), clear_only.upload(), mixed.upload());

    let min = GL_TEXTURE_MIN_LOD;
    let max = GL_TEXTURE_MAX_LOD;
    let invalid_pname = 0xffff;
    let real_min = (-2.25_f32).to_bits();
    let real_max = 3.75_f32.to_bits();
    let wrong_min = 0.5_f32.to_bits();
    let wrong_max = 7.0_f32.to_bits();
    for (g, name) in [(&mut legacy, l), (&mut clear_only, c)] {
        assert_eq!(g.set(TWO_D, min, wrong_min, real_min), 0);
        assert_eq!(g.set(TWO_D, max, wrong_max, real_max), 0);
        assert_eq!(g.set(TWO_D, min, QNAN, real_min), INVALID_OPERATION);
        assert_eq!(g.lod(name), [0.5, 7.0]);
    }
    assert_eq!(mixed.set(TWO_D, min, wrong_min, real_min), 0);
    assert_eq!(mixed.lod(a), [-2.25, 1000.0]);
    assert_eq!(mixed.set(TWO_D, max, wrong_max, real_max), 0);
    let selected = mixed.lod(a);
    assert_eq!(selected, [-2.25, 3.75]);

    // Report actual backend error state from a separate guest glGetError call.
    let bad_float = mixed.set(TWO_D, min, wrong_min, QNAN);
    let bad_pname = mixed.set(TWO_D, invalid_pname, wrong_max, real_max);
    let bad_target = mixed.set(CUBEMAP, max, wrong_max, real_max);
    assert_eq!([bad_float, bad_pname, bad_target], [INVALID_OPERATION, INVALID_OPERATION, 0x0500]);
    assert_eq!(mixed.lod(a), selected);
    let zero_with_nan_gpr = mixed.set(TWO_D, min, QNAN, 0.0_f32.to_bits());
    let zero_lod = mixed.lod(a);
    assert_eq!(zero_with_nan_gpr, 0);
    assert_eq!(zero_lod, [0.0, 3.75]);

    let b = mixed.upload();
    assert_ne!(a, b);
    assert_eq!(mixed.lod(a), zero_lod);
    assert_eq!(mixed.set(TWO_D, min, wrong_min, (-8.0_f32).to_bits()), 0);
    mixed.set_vec(max, 1.25);
    let second = mixed.lod(b);
    assert_eq!(second, [-8.0, 1.25]);
    mixed.bind(a);
    assert_eq!(mixed.set(TWO_D, max, wrong_max, 2.5_f32.to_bits()), 0);
    let first_after_rebind = mixed.lod(a);
    assert_eq!(first_after_rebind, [0.0, 2.5]);
    assert_eq!(mixed.lod(b), second);

    println!(
        "\nEGL_WAVE29_PROOF {{\"backend\":\"software\",\"aapcs64_lod\":{selected:?},\
         \"aapcs64_zero_with_nan_w2\":{zero_lod:?},\"legacy_lod\":{:?},\
         \"clear_color_only_lod\":{:?},\"first_after_rebind\":{first_after_rebind:?},\
         \"second_lod\":{second:?},\"guest_errors\":{:?},\"legacy_dbt\":{:?},\
         \"clear_color_only_dbt\":{:?},\"aapcs64_dbt\":{:?},\
         \"angle_tested\":false,\"lod_sampling_tested\":false}}",
        legacy.lod(l), clear_only.lod(c), [bad_binding, bad_float, bad_pname, bad_target, zero_with_nan_gpr],
        legacy.dbt_counts(), clear_only.dbt_counts(), mixed.dbt_counts(),
    );
}
