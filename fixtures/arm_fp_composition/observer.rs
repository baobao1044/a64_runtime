use super::*;
use crate::guest_gles_bridge::{RenderBackendKind, GL_TEXTURE_MIN_LOD};

const DATA: u64 = 0x5000_0000;
const PIXELS: u64 = DATA + 0x80;
const GUARD: u8 = 0xa5;
const SHADOW: [u64; 5] = [0x4150_0000, 0x40c0_0000, DATA, 0x3e80_0000, PIXELS];
const SINE_HALF: f32 = 0.479_425_55;
const REMAINDER_HALF: f32 = 0.229_425_55;
const FRAME_CASES: [[f32; 5]; 2] = [
    [0.5, 0.25, 0.5, 0.875, 1.0],
    [-0.0, 0.25, 0.25, 0.125, 0.5],
];
const EXPECT_COMBINED: bool = false;

fn trap(bridge: &mut BionicJniBridge, sym: &str, args: &[u64]) -> u64 {
    let result = bridge.call(BionicJniBridge::bionic_imports()[sym], args, 32).unwrap();
    assert_eq!(result.trap_calls, 1, "{sym}");
    result.x0
}

fn init_software_pbuffer(bridge: &mut BionicJniBridge) {
    bridge.memory_mut().map(DATA, 4096, Perms::READ_WRITE, &[]).unwrap();
    let dpy = trap(bridge, "eglGetDisplay", &[0]);
    assert_ne!(dpy, 0);
    assert_eq!(trap(bridge, "eglInitialize", &[dpy, 0, 0]), 1);
    assert_eq!(trap(bridge, "eglChooseConfig", &[dpy, 0, DATA, 1, DATA + 8]), 1);
    let cfg = bridge.memory().read_u64(DATA).unwrap();
    assert_ne!(cfg, 0);
    let ctx = trap(bridge, "eglCreateContext", &[dpy, cfg, 0, 0]);
    assert_ne!(ctx, 0);
    for (i, val) in [0x3057, 2, 0x3056, 2, 0x3038].into_iter().enumerate() {
        bridge.memory_mut().write_u32(DATA + 16 + i as u64 * 4, val).unwrap();
    }
    let surf = trap(bridge, "eglCreatePbufferSurface", &[dpy, cfg, DATA + 16]);
    assert_ne!(surf, 0);
    assert_eq!(trap(bridge, "eglMakeCurrent", &[dpy, surf, surf, ctx]), 1);
    let gl = bridge.gles().unwrap();
    assert_eq!(gl.backend_kind(), RenderBackendKind::Software);
    assert!(gl.angle_info().is_none());
    assert_eq!(gl.surface_dimensions(), Some((2, 2)));
}

fn assert_budget_refused(bridge: &mut BionicJniBridge, entry: u64) {
    bridge.memory_mut().write(DATA, &[GUARD; 28]).unwrap();
    bridge.memory_mut().write(PIXELS - 4, &[GUARD; 24]).unwrap();
    let stats = bridge.dbt_test_steps;
    assert!(matches!(bridge.call(entry, &SHADOW, 0),
        Err(BridgeError::Machine(MachineError::BudgetExhausted { .. }))));
    assert_eq!(stats, bridge.dbt_test_steps);
    let mut input = [0; 28];
    let mut pixels = [0; 24];
    bridge.memory().read(DATA, &mut input).unwrap();
    bridge.memory().read(PIXELS - 4, &mut pixels).unwrap();
    assert_eq!(input, [GUARD; 28]);
    assert_eq!(pixels, [GUARD; 24]);
}

fn render_case(bridge: &mut BionicJniBridge, name: &str, case: usize,
               expected_math: [f32; 2], ulps: [u32; 2], expected_rgba: [u8; 4]) {
    let entry = bridge.lookup_symbol("paint_one_frame").unwrap();
    for (i, value) in FRAME_CASES[case].into_iter().enumerate() {
        bridge.memory_mut().write_u32(DATA + 4 * i as u64, value.to_bits()).unwrap();
    }
    bridge.memory_mut().write(DATA + 20, &[GUARD; 8]).unwrap();
    bridge.memory_mut().write(PIXELS - 4, &[GUARD; 24]).unwrap();
    let allocations = (bridge.arena.live_bytes(), bridge.arena.allocated_count());
    let before = bridge.dbt_test_steps;
    let result = bridge.call(entry, &SHADOW, 256).unwrap();
    let after = bridge.dbt_test_steps;
    let measured = [after.0 - before.0, after.1 - before.1, after.2 - before.2];
    assert_eq!((result.x0, result.trap_calls, result.instructions), (0, 6, measured[0]));
    assert_eq!((result.live_alloc_bytes, result.live_alloc_count), allocations);
    #[cfg(all(windows, target_arch = "x86_64"))]
    assert!(measured[1] > 0 && measured[2] == 0, "{measured:?}");
    #[cfg(not(all(windows, target_arch = "x86_64")))]
    assert_eq!(measured, [measured[0], 0, measured[0]]);
    let actual = [bridge.memory().read_u32(DATA + 20).unwrap(),
                  bridge.memory().read_u32(DATA + 24).unwrap()];
    let oracle = expected_math.map(f32::to_bits);
    for ((got, expected), tolerance) in actual.into_iter().zip(oracle).zip(ulps) {
        assert!(got.abs_diff(expected) <= tolerance, "{name} {case}: {actual:08x?} vs {oracle:08x?}");
    }
    let mut bytes = [0; 24];
    bridge.memory().read(PIXELS - 4, &mut bytes).unwrap();
    assert_eq!(&bytes[..4], &[GUARD; 4]);
    assert_eq!(&bytes[20..], &[GUARD; 4]);
    assert_eq!(&bytes[4..20], expected_rgba.repeat(4), "{name} {case}");
    for (i, original) in FRAME_CASES[case].into_iter().enumerate() {
        assert_eq!(bridge.memory().read_u32(DATA + 4 * i as u64).unwrap(), original.to_bits());
    }
    println!("OWNED_FP_ROW {{\"mode\":\"{name}\",\"case\":{case},\"math_bits\":{actual:?},\"oracle_bits\":{oracle:?},\"rgba\":{expected_rgba:?},\"dbt\":{measured:?},\"plt_traps\":6,\"pixels\":4,\"guards\":true}}");
}

#[test]
#[ignore = "requires the owned compiled AArch64 FP/GLES pipeline"]
fn real_owned_fp_pipeline_composes_exact_calls() {
    let elf = std::fs::read(std::env::var_os("A64_OWNED_FP_PIPELINE_ELF").unwrap()).unwrap();
    assert!(elf.len() <= 32 * 1024);
    let dsos = [("libowned_fp_pipeline.so", elf.as_slice())];
    let mut legacy = BionicJniBridge::link(&dsos).unwrap();
    init_software_pbuffer(&mut legacy);
    assert_eq!(trap(&mut legacy, "sinf", &[0x8000_0000]), 0x8000_0000);
    assert_eq!(trap(&mut legacy, "fmodf", &SHADOW[..2]), 0x3f80_0000);
    trap(&mut legacy, "glClearColor", &[0x3f80_0000, 0, 0, 0x3f80_0000]);
    trap(&mut legacy, "glClear", &[0x4000]);
    trap(&mut legacy, "glReadPixels", &[0, 0, 2, 2, 0x1908, 0x1401, PIXELS]);
    assert_eq!(legacy.memory().read_u32(PIXELS).unwrap().to_le_bytes(), [255, 0, 0, 255]);
    assert_eq!(trap(&mut legacy, "glGetError", &[]), 0);

    let mut sinf = BionicJniBridge::link_with_aapcs64_sinf(&dsos).unwrap();
    init_software_pbuffer(&mut sinf);
    render_case(&mut sinf, "sinf_only", 0, [SINE_HALF, SINE_HALF], [1, 1], [255, 255, 255, 64]);

    let mut fmodf = BionicJniBridge::link_with_aapcs64_fmodf(&dsos).unwrap();
    init_software_pbuffer(&mut fmodf);
    render_case(&mut fmodf, "fmodf_only", 0, [0.5, 0.0], [0, 0], [107, 255, 255, 64]);

    let mut clear = BionicJniBridge::link_with_aapcs64_gl_clear_color(&dsos).unwrap();
    init_software_pbuffer(&mut clear);
    render_case(&mut clear, "clear_only", 0, [0.5, 0.5], [0, 0], [128, 128, 223, 255]);

    let mut selected = BionicJniBridge::link_with_aapcs64_gl_clear_color(&dsos).unwrap(); // chosen mode
    init_software_pbuffer(&mut selected);
    let start = selected.lookup_symbol("paint_one_frame").unwrap();
    assert_budget_refused(&mut selected, start);
    if EXPECT_COMBINED {
        render_case(&mut selected, "selected", 0, [SINE_HALF, REMAINDER_HALF], [1, 2], [59, 128, 223, 255]);
    } else {
        render_case(&mut selected, "selected", 0, [0.5, 0.5], [0, 0], [128, 128, 223, 255]);
    }
    render_case(&mut selected, "selected", 1, [-0.0, -0.0], [0, 0], [0, 64, 32, 128]);

    // Unrelated imported GLES and libm remain legacy; controlled direct
    // GPR calls see the same W2 texture parameter, and W0 scalar return.
    assert_eq!(trap(&mut selected, "cosf", &[0]), 0x3f80_0000);
    trap(&mut selected, "glGenTextures", &[1, DATA + 0x40]);
    let name = selected.memory().read_u32(DATA + 0x40).unwrap();
    assert_ne!(name, 0);
    trap(&mut selected, "glBindTexture", &[0x0de1, u64::from(name)]);
    let upload = selected.lookup_symbol("seed_one_texture").unwrap();
    selected.memory_mut().write(PIXELS, &[1, 2, 3, 255]).unwrap();
    assert_eq!(selected.call(upload, &[PIXELS], 80).unwrap().trap_calls, 1);
    trap(&mut selected, "glTexParameterf",
         &[0x0de1, u64::from(GL_TEXTURE_MIN_LOD), u64::from(1.25f32.to_bits())]);
    let handle = selected.gl_tex_map[&name];
    assert_eq!(selected.gles().unwrap().texture_lod_bounds(handle).unwrap(), [1.25, 1000.]);
    assert_eq!(trap(&mut selected, "glGetError", &[]), 0);
    assert!(!BionicJniBridge::bionic_imports().contains_key("glUniform1f"));
    assert!(!selected.uniform_1f_aapcs64);
    println!("OWNED_FP_SCOPE {{\"combined\":{EXPECT_COMBINED},\"legacy_gpr\":true,\"unrelated_cosf_and_texture_gpr\":true,\"uniform_import_absent\":true,\"zero_budget_no_writes\":true}}");
}
