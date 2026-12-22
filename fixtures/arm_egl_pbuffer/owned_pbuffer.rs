//! Owned ARM64 bridge integration. All EGL/GLES actions are guest BLR calls.
use super::*;
use crate::guest_gles_bridge::RenderBackendKind;

const DATA: u64 = 0x5000_0000;
const PC: u64 = 0x5001_0000;
const CFG_CELL: u64 = DATA + 0x700;
const DIM_CELL: u64 = DATA + 0x710;
const ATTR_A: u64 = DATA + 0x740;
const ATTR_B: u64 = DATA + 0x760;
const ATTR_INVALID: u64 = DATA + 0x780;
const READ_A: u64 = DATA + 0x810;
const READ_PRESERVED: u64 = DATA + 0x910;
const READ_COLD: u64 = DATA + 0xa10;
const READ_B: u64 = DATA + 0xb10;
const SCRATCH: usize = 96;
const GUARD: usize = 16;
const FILL: u8 = 0xa5;
const SCISSOR: u64 = 0x0c11;
const COLOR: u64 = 0x4000;
const IDLE: u64 = u64::MAX;
const NATIVE: bool = cfg!(all(windows, target_arch = "x86_64"));
const WORDS: [u32; 18] = [
    0xa9be_7bfd, 0xa901_53f3, 0xaa00_03f3, 0xaa01_03f4, 0xf940_0270, 0xa940_8660,
    0xa941_8e62, 0xa942_9664, 0xa943_9e66, 0xd63f_0200, 0xf900_2660, 0x9101_4273,
    0xf100_0694, 0x54ff_fee1, 0xa941_53f3, 0xa8c2_7bfd, 0x5280_0000, 0xd65f_03c0,
];

#[derive(Default)]
struct Totals {
    guest_instructions: u64,
    trap_calls: u64,
    native_entries: u64,
    interpreter_steps: u64,
}

struct Guest {
    bridge: BionicJniBridge,
    imports: BTreeMap<String, u64>,
    totals: Totals,
}

impl Guest {
    fn new() -> Self {
        // Existing owned ELF map/bridge bootstrap. Its own RX is not called.
        let elf = include_bytes!("../arm_alloc/libconsumer.so");
        let mut bridge = BionicJniBridge::link(&[("libconsumer.so", elf)]).unwrap();
        assert!(bridge.gles().is_none());
        let code: Vec<_> = WORDS.into_iter().flat_map(u32::to_le_bytes).collect();
        bridge.memory_mut().map(PC, code.len(), Perms::READ_EXECUTE, &code).unwrap();
        bridge.memory_mut().map(DATA, 4096, Perms::READ_WRITE, &[]).unwrap();
        Self { bridge, imports: BionicJniBridge::bionic_imports(), totals: Totals::default() }
    }

    fn batch(&mut self, calls: &[(&str, &[u64])]) -> Vec<u64> {
        assert!((1..=16).contains(&calls.len()));
        let mut args = Vec::new();
        for (name, values) in calls {
            assert!(values.len() <= 8);
            args.push(self.imports[*name]);
            args.extend((0..8).map(|i| values.get(i).copied().unwrap_or(0)));
            args.push(IDLE);
        }
        let bytes: Vec<_> = args.into_iter().flat_map(u64::to_le_bytes).collect();
        self.bridge.memory_mut().write(DATA, &bytes).unwrap();
        let before = self.bridge.dbt_test_steps;
        let run = self.bridge.call(PC, &[DATA, calls.len() as u64], 256).unwrap();
        let after = self.bridge.dbt_test_steps;
        let (retired, native, interpreted) = (after.0 - before.0, after.1 - before.1, after.2 - before.2);
        let expected = 8 + 11 * calls.len() as u64;
        assert_eq!((run.x0, run.instructions, run.trap_calls, retired),
                   (0, expected, calls.len() as u64, expected), "{calls:?}");
        if NATIVE {
            assert!(native > 0 && interpreted == 0, "{native}/{interpreted}: {calls:?}");
        } else {
            assert_eq!((native, interpreted), (0, expected));
        }
        self.totals.guest_instructions += retired;
        self.totals.trap_calls += run.trap_calls;
        self.totals.native_entries += native;
        self.totals.interpreter_steps += interpreted;
        (0..calls.len()).map(|i| {
            let result = self.bridge.memory().read_u64(DATA + i as u64 * 80 + 72).unwrap();
            assert_ne!(result, IDLE);
            result
        }).collect()
    }

    fn attrs(&mut self, address: u64, w: u32, h: u32) {
        let attrs: Vec<_> = [0x3057, w, 0x3056, h, 0x3038]
            .into_iter().flat_map(u32::to_le_bytes).collect();
        self.bridge.memory_mut().write(address, &attrs).unwrap();
    }

    fn init_readback(&mut self, start: u64) {
        self.bridge.memory_mut().write(start - GUARD as u64, &[FILL; SCRATCH]).unwrap();
    }

    fn readback(&self, addr: u64, expected_rows: &[&str]) -> String {
        let mut buf = [0; SCRATCH];
        self.bridge.memory().read(addr - GUARD as u64, &mut buf).unwrap();
        let length = expected_rows.iter().map(|row| row.len()).sum::<usize>() * 4;
        assert_eq!(buf[..GUARD], [FILL; GUARD]);
        assert!(buf[GUARD + length..].iter().all(|&byte| byte == FILL));
        // Independent literal byte oracle; no use of the renderer's conversion/format helpers.
        let repr = |rgba: &[u8]| match rgba {
            [0, 0, 0, 0] => 'K',
            [255, 0, 0, 255] => 'R',
            [0, 0, 255, 255] => 'B',
            [0, 255, 0, 0] => 'G',
            [255, 255, 255, 255] => 'W',
            other => panic!("unexpected RGBA pixel {other:?}"),
        };
        let width = expected_rows[0].len();
        let actual = buf[GUARD..GUARD + length].chunks_exact(width * 4)
            .map(|row| row.chunks_exact(4).map(repr).collect::<String>()).collect::<Vec<_>>();
        assert_eq!(actual, expected_rows);
        actual.join("|")
    }

    fn query_dimensions(&mut self, dpy: u64, surface: u64, w: u32, h: u32) {
        assert_eq!(self.batch(&[
            ("eglQuerySurface", &[dpy, surface, 0x3057, DIM_CELL]),
            ("eglQuerySurface", &[dpy, surface, 0x3056, DIM_CELL + 4]),
        ]), [1, 1]);
        assert_eq!(self.bridge.memory().read_u32(DIM_CELL), Ok(w));
        assert_eq!(self.bridge.memory().read_u32(DIM_CELL + 4), Ok(h));
        assert_eq!(self.bridge.gles().unwrap().surface_dimensions(), Some((w, h)));
    }
}

fn color(bits: [u8; 4]) -> [u64; 4] {
    // Only the exact 0.0/1.0 f32 bit patterns in the modeled bridge GPR convention.
    bits.map(|v| match v {
        0 => 0,
        255 => 0x3f80_0000,
        _ => unreachable!("this fixture uses exact unit/zero color channels"),
    })
}

#[test]
fn real_guest_egl_software_asymmetric_readback_and_recreate() {
    let mut guest = Guest::new();
    let dpy = guest.batch(&[("eglGetDisplay", &[0])])[0];
    assert_ne!(dpy, 0);
    assert_eq!(guest.batch(&[
        ("eglInitialize", &[dpy, 0, 0]),
        ("eglChooseConfig", &[dpy, 0, CFG_CELL, 1, CFG_CELL + 8]),
    ]), [1, 1]);
    let cfg = guest.bridge.memory().read_u64(CFG_CELL).unwrap();
    assert_eq!(guest.bridge.memory().read_u32(CFG_CELL + 8), Ok(1));
    assert_ne!(cfg, 0);
    assert_eq!(guest.bridge.gles().unwrap().backend_kind(), RenderBackendKind::Software);
    assert!(guest.bridge.gles().unwrap().angle_info().is_none());
    guest.attrs(ATTR_A, 5, 3);
    guest.attrs(ATTR_B, 3, 2);
    guest.attrs(ATTR_INVALID, 0, 2);
    let a = guest.batch(&[
        ("eglCreateContext", &[dpy, cfg, 0, 0]),
        ("eglCreatePbufferSurface", &[dpy, cfg, ATTR_A]),
    ]);
    assert!(a.iter().all(|&handle| handle != 0));
    assert_eq!(guest.batch(&[("eglMakeCurrent", &[dpy, a[1], a[1], a[0]])]), [1]);
    guest.query_dimensions(dpy, a[1], 5, 3);
    for cell in [READ_A, READ_PRESERVED, READ_COLD, READ_B] { guest.init_readback(cell); }
    let red = color([255, 0, 0, 255]);
    let blue = color([0, 0, 255, 255]);
    let green = color([0, 255, 0, 0]);
    let white = color([255, 255, 255, 255]);
    let black = color([0, 0, 0, 0]);
    // glReadPixels targets origin-zero RGBA/UNSIGNED_BYTE in the modeled contract.
    let results = guest.batch(&[
        ("glDisable", &[SCISSOR]),
        ("glClearColor", &black), ("glClear", &[COLOR]),
        ("glEnable", &[SCISSOR]),
        ("glScissor", &[0, 0, 5, 1]), ("glClearColor", &red), ("glClear", &[COLOR]),
        ("glScissor", &[0, 2, 5, 1]), ("glClearColor", &blue), ("glClear", &[COLOR]),
        ("glScissor", &[1, 1, 2, 1]), ("glClearColor", &green), ("glClear", &[COLOR]),
        ("glScissor", &[4, 1, 1, 1]), ("glClearColor", &white), ("glClear", &[COLOR]),
    ]);
    assert_eq!(results, [0; 16]);
    let rows_a = ["RRRRR", "KGGKW", "BBBBB"];
    assert_eq!(guest.batch(&[
        ("glReadPixels", &[0, 0, 5, 3, 0x1908, 0x1401, READ_A]),
        ("glGetError", &[]),
    ]), [0, 0]);
    let read_a = guest.readback(READ_A, &rows_a);

    // Ordinary invalid dimension: do not disturb the live surface or its pixels.
    assert_eq!(guest.batch(&[
        ("eglCreatePbufferSurface", &[dpy, cfg, ATTR_INVALID]),
        ("eglGetCurrentContext", &[]),
        ("glReadPixels", &[0, 0, 5, 3, 0x1908, 0x1401, READ_PRESERVED]),
        ("glGetError", &[]),
        ("eglSwapBuffers", &[dpy, a[1]]),
    ]), [0, a[0], 0, 0, 1]);
    guest.query_dimensions(dpy, a[1], 5, 3);
    let preserved = guest.readback(READ_PRESERVED, &rows_a);
    assert_eq!(guest.bridge.gles().unwrap().egl_swap_count(), 1);

    // Disable old scissor explicitly. Recreate the storage, not an implicit
    // reset of every modeled GL context field or a real EGL scheduler.
    assert_eq!(guest.batch(&[
        ("glDisable", &[SCISSOR]),
        ("eglMakeCurrent", &[dpy, 0, 0, 0]),
        ("eglDestroySurface", &[dpy, a[1]]),
        ("eglDestroyContext", &[dpy, a[0]]),
        ("eglGetCurrentContext", &[]),
    ]), [0, 1, 1, 1, 0]);
    let b = guest.batch(&[
        ("eglCreateContext", &[dpy, cfg, 0, 0]),
        ("eglCreatePbufferSurface", &[dpy, cfg, ATTR_B]),
    ]);
    assert!(b.iter().all(|&handle| handle != 0 && !a.contains(&handle)));
    assert_eq!(guest.batch(&[("eglMakeCurrent", &[dpy, b[1], b[1], b[0]])]), [1]);
    guest.query_dimensions(dpy, b[1], 3, 2);
    assert_eq!(guest.batch(&[
        ("glReadPixels", &[0, 0, 3, 2, 0x1908, 0x1401, READ_COLD]),
        ("glGetError", &[]),
    ]), [0, 0]);
    let cold_b = guest.readback(READ_COLD, &["KKK", "KKK"]);
    assert_eq!(guest.batch(&[
        ("glClearColor", &blue), ("glClear", &[COLOR]),
        ("glEnable", &[SCISSOR]),
        ("glScissor", &[1, 0, 1, 2]), ("glClearColor", &white), ("glClear", &[COLOR]),
        ("glScissor", &[2, 1, 1, 1]), ("glClearColor", &green), ("glClear", &[COLOR]),
        ("glReadPixels", &[0, 0, 3, 2, 0x1908, 0x1401, READ_B]),
        ("glGetError", &[]),
        ("glDisable", &[SCISSOR]),
        ("eglSwapBuffers", &[dpy, b[1]]),
    ]), [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    let read_b = guest.readback(READ_B, &["BWB", "BWG"]);
    assert_eq!(guest.bridge.gles().unwrap().egl_swap_count(), 2);

    assert_eq!(guest.batch(&[
        ("eglMakeCurrent", &[dpy, 0, 0, 0]),
        ("eglDestroySurface", &[dpy, b[1]]),
        ("eglDestroyContext", &[dpy, b[0]]),
        ("eglTerminate", &[dpy]),
        ("eglGetCurrentContext", &[]),
    ]), [1, 1, 1, 1, 0]);
    assert_eq!(guest.bridge.gles().unwrap().surface_dimensions(), None);
    assert!(guest.bridge.gles().unwrap().angle_info().is_none());

    println!(
        concat!(
            "\nEGL_WAVE27_PROOF {{\"backend\":\"software\",\"a_rows\":\"{}\",",
            "\"invalid_preserved_rows\":\"{}\",\"new_surface_rows\":\"{}\",\"b_rows\":\"{}\",",
            "\"guest_instructions\":{},\"trap_calls\":{},\"native_entries\":{},\"interpreter_steps\":{},",
            "\"modeled_swaps\":2,\"checked_readback_guards\":true,\"angle_tested\":false,",
            "\"visible_window\":false,\"android_tested\":false}}"
        ),
        read_a, preserved, cold_b, read_b, guest.totals.guest_instructions,
        guest.totals.trap_calls, guest.totals.native_entries, guest.totals.interpreter_steps,
    );
}
