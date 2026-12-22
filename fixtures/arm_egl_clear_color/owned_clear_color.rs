//! Real C/Clang -> AArch64 ELF PLT -> modeled glClearColor -> software RGBA8.
use super::*;
use crate::guest_gles_bridge::RenderBackendKind;

const LIBRARY: &str = "libownedclear.so";
const DATA: u64 = 0x5000_0000;
const PIXELS: u64 = DATA + 0x50;
const DYNAMIC_COLOR: u64 = DATA + 0x80;
const GUARD: u8 = 0xa5;
const POISON_RED: [u64; 4] = [0x3f80_0000, 0, 0, 0x3f80_0000];
const POISON_WHITE: [u64; 4] = [0x3f80_0000; 4];
const RED: [u8; 4] = [255, 0, 0, 255];
const WHITE: [u8; 4] = [255; 4];
// Literal software UNORM8 oracles, independent of the renderer's conversion.
const ASYMMETRIC: [u8; 4] = [64, 191, 255, 0];
const TRANSPARENT: [u8; 4] = [0; 4];
const ACROSS_TRAP: [u8; 4] = [255, 32, 0, 128];

struct Guest(BionicJniBridge);

impl Guest {
    fn new(bytes: &[u8], aapcs64: bool) -> Self {
        let dsos = [(LIBRARY, bytes)];
        let mut bridge = if aapcs64 {
            BionicJniBridge::link_with_aapcs64_gl_clear_color(&dsos)
        } else {
            BionicJniBridge::link(&dsos)
        }
        .unwrap();
        bridge
            .memory_mut()
            .map(DATA, 4096, Perms::READ_WRITE, &[])
            .unwrap();
        let mut guest = Self(bridge);
        let dpy = guest.egl("eglGetDisplay", &[0]);
        assert_ne!(dpy, 0);
        assert_eq!(guest.egl("eglInitialize", &[dpy, 0, 0]), 1);
        assert_eq!(guest.egl("eglChooseConfig", &[dpy, 0, DATA, 1, DATA + 8]), 1);
        let cfg = guest.0.memory().read_u64(DATA).unwrap();
        assert_ne!(cfg, 0);
        let ctx = guest.egl("eglCreateContext", &[dpy, cfg, 0, 0]);
        assert_ne!(ctx, 0);
        for (i, val) in [0x3057, 2, 0x3056, 2, 0x3038].into_iter().enumerate() {
            guest.0.memory_mut().write_u32(DATA + 16 + i as u64 * 4, val).unwrap();
        }
        let surf = guest.egl("eglCreatePbufferSurface", &[dpy, cfg, DATA + 16]);
        assert_ne!(surf, 0);
        assert_eq!(guest.egl("eglMakeCurrent", &[dpy, surf, surf, ctx]), 1);
        let gl = guest.0.gles().unwrap();
        assert_eq!(gl.backend_kind(), RenderBackendKind::Software);
        assert!(gl.angle_info().is_none());
        assert_eq!(gl.surface_dimensions(), Some((2, 2)));
        guest
    }

    fn egl(&mut self, sym: &str, args: &[u64]) -> u64 {
        self.0.call(BionicJniBridge::bionic_imports()[sym], args, 32).unwrap().x0
    }

    fn function(&mut self, name: &str, args: &[u64], traps: u64) {
        let entry = self.0.lookup_symbol(name).unwrap();
        let result = self.0.call(entry, args, 128).unwrap();
        assert_eq!((result.x0, result.trap_calls), (0, traps), "{name}");
    }

    fn measure(&mut self, name: &str, integer_inputs: &[u64], color_traps: u64, expected: [u8; 4]) -> [u64; 3] {
        self.0.memory_mut().write(PIXELS - 4, &[GUARD; 24]).unwrap();
        let before = self.0.dbt_test_steps;
        self.function(name, integer_inputs, color_traps);
        self.function("fixture_clear_read_rgba8", &[PIXELS], 3);
        let after = self.0.dbt_test_steps;
        let mut bytes = [0; 24];
        self.0.memory().read(PIXELS - 4, &mut bytes).unwrap();
        assert_eq!(&bytes[..4], &[GUARD; 4]);
        assert_eq!(&bytes[20..], &[GUARD; 4]);
        assert_eq!(&bytes[4..20], expected.repeat(4));
        let metrics = [after.0 - before.0, after.1 - before.1, after.2 - before.2];
        assert!(metrics[0] > 4);
        if cfg!(all(windows, target_arch = "x86_64")) {
            assert!(metrics[1] > 0 && metrics[2] == 0, "{metrics:?}");
        } else {
            assert_eq!(metrics, [metrics[0], 0, metrics[0]]);
        }
        metrics
    }
}

#[test]
#[ignore = "compile the owned AArch64 C fixture with fixtures/arm_egl_clear_color/probe.py"]
fn clang_guest_clear_color_uses_explicit_aapcs64_opt_in() {
    let path = std::env::var_os("A64_OWNED_CLEAR_COLOR_ELF").expect("use the owned fixture probe");
    let bytes = std::fs::read(path).unwrap();
    let mut legacy = Guest::new(&bytes, false);
    let mut aapcs64 = Guest::new(&bytes, true);

    // Same compiled ELF and conflicting GPR values in both independent bridges.
    let legacy_rgb = legacy.measure("fixture_set_asymmetric", &POISON_RED, 1, RED);
    let fp_rgb = aapcs64.measure("fixture_set_asymmetric", &POISON_RED, 1, ASYMMETRIC);
    let legacy_zero = legacy.measure("fixture_set_zero", &POISON_WHITE, 1, WHITE);
    let fp_zero = aapcs64.measure("fixture_set_zero", &POISON_WHITE, 1, TRANSPARENT);

    // Actual volatile C loads before glGetError. The compiler carries these
    // values in callee-saved vector registers over the intervening trap.
    for (i, bits) in [0x3f80_0000, 0x3e00_0000, 0, 0x3f00_0000].into_iter().enumerate() {
        aapcs64.0.memory_mut().write_u32(DYNAMIC_COLOR + i as u64 * 4, bits).unwrap();
    }
    let stay = aapcs64.measure("fixture_set_across_trap", &[DYNAMIC_COLOR], 2, ACROSS_TRAP);

    println!(
        "\nEGL_WAVE28_PROOF {{\"backend\":\"software\",\"legacy_asymmetric\":{RED:?},\
         \"legacy_zero_call\":{WHITE:?},\"aapcs64_asymmetric\":{ASYMMETRIC:?},\
         \"aapcs64_zero_call\":{TRANSPARENT:?},\"legacy_rgb_dbt\":{legacy_rgb:?},\
         \"legacy_zero_dbt\":{legacy_zero:?},\"aapcs64_rgb_dbt\":{fp_rgb:?},\
         \"aapcs64_zero_dbt\":{fp_zero:?},\"aapcs64_across_trap\":{ACROSS_TRAP:?},\
         \"aapcs64_across_trap_dbt\":{stay:?},\"traps_per_simple_render\":4,\
         \"traps_for_preserved_render\":5,\"pixels_per_render\":4,\"readback_guards\":true}}"
    );
}
