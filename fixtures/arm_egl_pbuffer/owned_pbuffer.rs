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

// C0 test-only variant of batch.S for the ninth AAPCS64 integer argument.
// Record is 88 bytes: trap address, x0..x7, ninth arg, result.
// Save x29/x30 and x19/x20 in the original 32-byte frame, then reserve
// a separate aligned 16-byte outgoing stack slot. Each loop writes only the
// ninth argument to [sp]; restore the outgoing slot and original frame before
// returning to the bridge sentinel. The original 8-arg batch remains unchanged.
const MAILBOX_BATCH9_PC: u64 = PC + 0x1000;
const MAILBOX_IDLE: u64 = 0xd3ad_a11c_51a1_1bad;
const MAILBOX_BATCH9_WORDS: [u32; 22] = [
    0xa9be_7bfd, 0xa901_53f3, 0xd100_43ff, 0xaa00_03f3, 0xaa01_03f4,
    0xf940_0270, 0xa940_8660, 0xa941_8e62, 0xa942_9664, 0xa943_9e66,
    0xf940_2671, 0xf900_03f1, 0xd63f_0200, 0xf900_2a60, 0x9101_6273,
    0xf100_0694, 0x54ff_fea1, 0x9100_43ff, 0xa941_53f3, 0xa8c2_7bfd,
    0x5280_0000, 0xd65f_03c0,
];

fn mailbox_batch9(guest: &mut Guest, calls: &[(&str, &[u64])]) -> Vec<u64> {
    assert!((1..=16).contains(&calls.len()));
    let mut args = Vec::new();
    for (name, values) in calls {
        assert!(values.len() <= 9);
        args.push(guest.imports[*name]);
        args.extend((0..9).map(|i| values.get(i).copied().unwrap_or(0)));
        args.push(MAILBOX_IDLE);
    }
    let bytes: Vec<_> = args.into_iter().flat_map(u64::to_le_bytes).collect();
    guest.bridge.memory_mut().write(DATA, &bytes).unwrap();
    let before = guest.bridge.dbt_test_steps;
    let run = guest.bridge.call(MAILBOX_BATCH9_PC, &[DATA, calls.len() as u64], 256).unwrap();
    let after = guest.bridge.dbt_test_steps;
    let (retired, native, interpreted) = (after.0 - before.0, after.1 - before.1, after.2 - before.2);
    // Five prologue words + 12 loop words and one trap per record + five epilogue words.
    let expected = 10 + 13 * calls.len() as u64;
    assert_eq!((run.x0, run.instructions, run.trap_calls, retired),
               (0, expected, calls.len() as u64, expected), "{calls:?}");
    if NATIVE {
        assert!(native > 0 && interpreted == 0, "{native}/{interpreted}: {calls:?}");
    } else {
        assert_eq!((native, interpreted), (0, expected));
    }
    guest.totals.guest_instructions += retired;
    guest.totals.trap_calls += run.trap_calls;
    guest.totals.native_entries += native;
    guest.totals.interpreter_steps += interpreted;
    (0..calls.len()).map(|i| {
        let result = guest.bridge.memory().read_u64(DATA + i as u64 * 88 + 80).unwrap();
        assert_ne!(result, MAILBOX_IDLE);
        result
    }).collect()
}

const MAILBOX_FDS: u64 = DATA + 0x7a0;
const MAILBOX_POLL: u64 = DATA + 0x7b0;
const MAILBOX_TEX: u64 = DATA + 0x7c0;
const MAILBOX_FBO: u64 = DATA + 0x7c4;
const MAILBOX_TX: u64 = DATA + 0xc20;
const MAILBOX_RX: u64 = DATA + 0xd20;
const MAILBOX_FRAME_BYTES: usize = 16;
const MAILBOX_GUARD_BYTES: usize = 2 * GUARD + MAILBOX_FRAME_BYTES;

// Writes only the poll descriptor, never the receive/frame storage.
fn mailbox_poll(guest: &mut Guest, fd: u64, expected: u16) {
    let mut desc = [0u8; 8];
    desc[..4].copy_from_slice(&(fd as u32).to_le_bytes());
    desc[4..6].copy_from_slice(&1u16.to_le_bytes()); // POLLIN
    desc[6..].copy_from_slice(&u16::MAX.to_le_bytes()); // trap must replace revents
    guest.bridge.memory_mut().write(MAILBOX_POLL, &desc).unwrap();
    assert_eq!(guest.batch(&[("poll", &[MAILBOX_POLL, 1, 0])]), [u64::from(expected != 0)]);
    let mut actual = [0; 8];
    guest.bridge.memory().read(MAILBOX_POLL, &mut actual).unwrap();
    assert_eq!(actual[..6], desc[..6]);
    assert_eq!(u16::from_le_bytes(actual[6..].try_into().unwrap()), expected);
}

fn mailbox_guarded_bytes(guest: &Guest, addr: u64, expected: &[u8; MAILBOX_FRAME_BYTES]) {
    let mut actual = [0; MAILBOX_GUARD_BYTES];
    guest.bridge.memory().read(addr - GUARD as u64, &mut actual).unwrap();
    assert_eq!(&actual[..GUARD], &[FILL; GUARD]);
    assert_eq!(&actual[GUARD..GUARD + MAILBOX_FRAME_BYTES], expected);
    assert_eq!(&actual[GUARD + MAILBOX_FRAME_BYTES..], &[FILL; GUARD]);
}

fn mailbox_fbo_readback(guest: &mut Guest, expected: &[&str]) -> String {
    guest.init_readback(READ_A);
    assert_eq!(guest.batch(&[
        ("glCheckFramebufferStatus", &[0x8d40]),
        ("glReadPixels", &[0, 0, 2, 2, 0x1908, 0x1401, READ_A]),
        ("glGetError", &[]),
    ]), [0x8cd5, 0, 0]);
    guest.readback(READ_A, expected)
}

#[test]
fn software_guest_mailbox_texture_readback_requires_complete_payload() {
    // Independent synthetic payloads in increasing guest y. White marker
    // moves from the fourth pixel to the first; alpha-zero green is deliberate.
    const RED: [u8; 4] = [255, 0, 0, 255];
    const GREEN: [u8; 4] = [0, 255, 0, 0];
    const BLUE: [u8; 4] = [0, 0, 255, 255];
    const WHITE: [u8; 4] = [255, 255, 255, 255];
    let a: [u8; 16] = [RED, GREEN, BLUE, WHITE].concat().try_into().unwrap();
    let b: [u8; 16] = [WHITE, BLUE, RED, GREEN].concat().try_into().unwrap();
    let mut guest = Guest::new();
    let code: Vec<_> = MAILBOX_BATCH9_WORDS.into_iter().flat_map(u32::to_le_bytes).collect();
    guest.bridge.memory_mut().map(MAILBOX_BATCH9_PC, code.len(), Perms::READ_EXECUTE, &code).unwrap();
    let fd_before = guest.bridge.vfs_open_fd_count();
    let sockets_before = guest.bridge.sockets.len();
    for addr in [MAILBOX_TX, MAILBOX_RX] {
        guest.bridge.memory_mut().write(addr - GUARD as u64, &[FILL; MAILBOX_GUARD_BYTES]).unwrap();
    }

    // This is the bridge's modeled in-process AF_UNIX channel, not a host
    // socket or actual renderer child. All I/O calls execute guest BLR.
    assert_eq!(guest.batch(&[("socketpair", &[AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, MAILBOX_FDS])]), [0]);
    let tx = u64::from(guest.bridge.memory().read_u32(MAILBOX_FDS).unwrap());
    let rx = u64::from(guest.bridge.memory().read_u32(MAILBOX_FDS + 4).unwrap());
    assert!(tx >= 3 && rx >= 3 && tx != rx);
    assert_eq!(guest.bridge.vfs_open_fd_count(), fd_before + 2);
    assert_eq!(guest.bridge.sockets.len(), sockets_before + 1);
    mailbox_poll(&mut guest, rx, 0);
    assert_eq!(mailbox_batch9(&mut guest, &[("read", &[rx, MAILBOX_RX, 16])]), [u64::MAX]);
    assert_eq!(guest.bridge.errno().unwrap(), EAGAIN);
    mailbox_guarded_bytes(&guest, MAILBOX_RX, &[FILL; 16]);

    // The host fixture supplies only the sender's owned bytes. The receiver
    // allocation is never filled by host copying; the modeled read writes it.
    guest.bridge.memory_mut().write(MAILBOX_TX, &a).unwrap();
    assert_eq!(guest.batch(&[("write", &[tx, MAILBOX_TX, 16])]), [16]);
    mailbox_poll(&mut guest, rx, 1);
    assert_eq!(guest.batch(&[("read", &[rx, MAILBOX_RX, 16])]), [16]);
    mailbox_poll(&mut guest, rx, 0);
    mailbox_guarded_bytes(&guest, MAILBOX_TX, &a);
    mailbox_guarded_bytes(&guest, MAILBOX_RX, &a);

    let dpy = guest.batch(&[("eglGetDisplay", &[0])])[0];
    assert_ne!(dpy, 0);
    assert_eq!(guest.batch(&[
        ("eglInitialize", &[dpy, 0, 0]),
        ("eglChooseConfig", &[dpy, 0, CFG_CELL, 1, CFG_CELL + 8]),
    ]), [1, 1]);
    let cfg = guest.bridge.memory().read_u64(CFG_CELL).unwrap();
    assert_ne!(cfg, 0);
    assert_eq!(guest.bridge.memory().read_u32(CFG_CELL + 8), Ok(1));
    guest.attrs(ATTR_A, 2, 2);
    let plane = guest.batch(&[
        ("eglCreateContext", &[dpy, cfg, 0, 0]),
        ("eglCreatePbufferSurface", &[dpy, cfg, ATTR_A]),
    ]);
    assert!(plane.iter().all(|&handle| handle != 0));
    assert_eq!(guest.batch(&[("eglMakeCurrent", &[dpy, plane[1], plane[1], plane[0]])]), [1]);
    assert_eq!(guest.bridge.gles().unwrap().backend_kind(), RenderBackendKind::Software);
    assert!(guest.bridge.gles().unwrap().angle_info().is_none());
    guest.query_dimensions(dpy, plane[1], 2, 2);

    assert_eq!(guest.batch(&[("glGenTextures", &[1, MAILBOX_TEX])]), [0]);
    let texture = u64::from(guest.bridge.memory().read_u32(MAILBOX_TEX).unwrap());
    assert_ne!(texture, 0);
    assert_eq!(guest.batch(&[("glBindTexture", &[0x0de1, texture])]), [0]);
    // The ninth argument is the same address just written by modeled read.
    // The first record checks prior error state; the second exercises stride,
    // loop branch, and real ninth-stack-argument texture transfer.
    assert_eq!(mailbox_batch9(&mut guest, &[
        ("glGetError", &[]),
        ("glTexImage2D", &[0x0de1, 0, 0x1908, 2, 2, 0, 0x1908, 0x1401, MAILBOX_RX]),
    ]), [0, 0]);
    assert_eq!(guest.batch(&[
        ("glGetError", &[]),
        ("glGenFramebuffers", &[1, MAILBOX_FBO]),
    ]), [0, 0]);
    let fbo = u64::from(guest.bridge.memory().read_u32(MAILBOX_FBO).unwrap());
    assert_ne!(fbo, 0);
    assert_eq!(guest.batch(&[
        ("glBindFramebuffer", &[0x8d40, fbo]),
        ("glFramebufferTexture2D", &[0x8d40, 0x8ce0, 0x0de1, texture, 0]),
    ]), [0, 0]);
    let first = mailbox_fbo_readback(&mut guest, &["RG", "BW"]);
    mailbox_guarded_bytes(&guest, MAILBOX_RX, &a);

    // After drain, readiness remains false and nonblocking read leaves the
    // old receive/frame bytes unchanged. No upload on this host-gated step.
    mailbox_poll(&mut guest, rx, 0);
    assert_eq!(mailbox_batch9(&mut guest, &[("read", &[rx, MAILBOX_RX, 16])]), [u64::MAX]);
    assert_eq!(guest.bridge.errno().unwrap(), EAGAIN);
    mailbox_guarded_bytes(&guest, MAILBOX_RX, &a);
    let empty = mailbox_fbo_readback(&mut guest, &["RG", "BW"]);

    // Split the second payload across a non-pixel-aligned 7 + 9 bytes. Host
    // orchestration waits for all 16; this is not guest protocol logic.
    guest.bridge.memory_mut().write(MAILBOX_TX, &b).unwrap();
    assert_eq!(guest.batch(&[("write", &[tx, MAILBOX_TX, 7])]), [7]);
    mailbox_poll(&mut guest, rx, 1);
    assert_eq!(guest.batch(&[("read", &[rx, MAILBOX_RX, 16])]), [7]);
    mailbox_poll(&mut guest, rx, 0);
    let mut partial = a;
    partial[..7].copy_from_slice(&b[..7]); // expected bytes only, never written to receiver
    mailbox_guarded_bytes(&guest, MAILBOX_RX, &partial);
    mailbox_guarded_bytes(&guest, MAILBOX_TX, &b);
    let incomplete = mailbox_fbo_readback(&mut guest, &["RG", "BW"]);

    assert_eq!(guest.batch(&[("write", &[tx, MAILBOX_TX + 7, 9])]), [9]);
    mailbox_poll(&mut guest, rx, 1);
    assert_eq!(guest.batch(&[("read", &[rx, MAILBOX_RX + 7, 9])]), [9]);
    mailbox_poll(&mut guest, rx, 0);
    mailbox_guarded_bytes(&guest, MAILBOX_TX, &b);
    mailbox_guarded_bytes(&guest, MAILBOX_RX, &b);
    // Same guest texture and FBO; no buffer resynthesis or host drawing.
    assert_eq!(mailbox_batch9(&mut guest, &[
        ("glGetError", &[]),
        ("glTexSubImage2D", &[0x0de1, 0, 0, 0, 2, 2, 0x1908, 0x1401, MAILBOX_RX]),
    ]), [0, 0]);
    let second = mailbox_fbo_readback(&mut guest, &["WB", "RG"]);
    mailbox_guarded_bytes(&guest, MAILBOX_RX, &b);

    assert_eq!(guest.batch(&[("close", &[tx])]), [0]);
    mailbox_poll(&mut guest, rx, 16); // POLLHUP, then EOF
    assert_eq!(guest.batch(&[("read", &[rx, MAILBOX_RX, 16]), ("close", &[rx])]), [0, 0]);
    mailbox_guarded_bytes(&guest, MAILBOX_RX, &b);
    assert_eq!(guest.bridge.vfs_open_fd_count(), fd_before);
    assert_eq!(guest.bridge.sockets.len(), sockets_before);
    assert_eq!(guest.batch(&[
        ("glBindFramebuffer", &[0x8d40, 0]),
        ("glDeleteFramebuffers", &[1, MAILBOX_FBO]),
        ("glDeleteTextures", &[1, MAILBOX_TEX]),
        ("glGetError", &[]),
        ("eglMakeCurrent", &[dpy, 0, 0, 0]),
        ("eglDestroySurface", &[dpy, plane[1]]),
        ("eglDestroyContext", &[dpy, plane[0]]),
        ("eglTerminate", &[dpy]),
    ]), [0, 0, 0, 0, 1, 1, 1, 1]);
    assert_eq!(guest.bridge.gles().unwrap().surface_dimensions(), None);

    println!(
        "C0_MAILBOX {{\"first\":\"{}\",\"empty\":\"{}\",\"partial\":\"{}\",\"second\":\"{}\",\"received\":[16,7,9],\"guest_instructions\":{},\"trap_calls\":{},\"native_entries\":{},\"interpreter_steps\":{},\"fd_cleanup\":true,\"guards\":true,\"host_orchestrated\":true}}",
        first, empty, incomplete, second, guest.totals.guest_instructions,
        guest.totals.trap_calls, guest.totals.native_entries, guest.totals.interpreter_steps,
    );
}

#[test]
fn guest_jni_static_int_calls_execute_owned_raw_dex() {
    use crate::dex::find_static_i32_method;
    use crate::dex_scalar_cfg::ScalarProgram;
    use std::{cell::RefCell, rc::Rc};

    // Explicit, test-only registration of three known ()I bodies. This is
    // not automatic Java class loading, DEX native admission or a JavaVM.
    const DEX: &[u8] = include_bytes!("../dex_shared/classes.dex");
    const CLASS: &str = "Lcom/example/dexshared/Branches;";
    const JNI_CLASS: &str = "com/example/dexshared/Branches";
    let mut guest = Guest::new();
    let class = guest.bridge.register_class(JNI_CLASS);
    let ledger = Rc::new(RefCell::new(Vec::new()));
    let methods = [
        ("countUp", 35u64),
        ("control", 20),
        ("countDown", 43),
    ];
    let registered: Vec<_> = methods
        .into_iter()
        .map(|(name, fuel)| {
            let method = find_static_i32_method(DEX, CLASS, name).unwrap();
            let program = ScalarProgram::build(method.registers, &method.code).unwrap();
            let ledger = Rc::clone(&ledger);
            guest.bridge.register_int_method(
                JNI_CLASS, name, "()I", true,
                Box::new(move |receiver, raw_args| {
                    // The modeled bridge always passes X3..X7; ()I consumes
                    // none of them. Record them, not as DEX inputs.
                    let args: [u64; 5] = raw_args.try_into().unwrap();
                    let run = program.run(fuel).unwrap();
                    ledger.borrow_mut().push((name, receiver, args, run.value, run.guest_steps));
                    Ok(run.value)
                }),
            )
        })
        .collect();
    assert_ne!(class, 0);
    assert!(registered.iter().all(|&mid| mid != 0));
    assert!(registered[0] != registered[1] && registered[0] != registered[2]
        && registered[1] != registered[2]);

    // Read the real modeled read-only table in the host fixture. Guest
    // BLR executes the resolved traps; the guest does not dereference JNIEnv.
    let env = guest.bridge.jni_env_ptr();
    let table = guest.bridge.memory().read_u64(env).unwrap();
    for (name, slot) in [
        ("jni.FindClass", JNI_SLOT_FIND_CLASS),
        ("jni.GetStaticMethodID", JNI_SLOT_GET_STATIC_METHOD_ID),
        ("jni.CallStaticIntMethod", JNI_SLOT_CALL_STATIC_INT_METHOD),
        ("jni.ExceptionCheck", JNI_SLOT_EXCEPTION_CHECK),
        ("jni.ExceptionClear", JNI_SLOT_EXCEPTION_CLEAR),
    ] {
        let target = guest.bridge.memory().read_u64(table + slot as u64 * 8).unwrap();
        assert_ne!(target, 0);
        assert!(guest.imports.insert(name.to_owned(), target).is_none());
    }

    // Separate cells above the existing batch records (16 * 80 bytes).
    const CLASS_CELL: u64 = DATA + 0x600;
    const SIG_CELL: u64 = DATA + 0x640;
    const WRONG_SIG_CELL: u64 = DATA + 0x650;
    const UP_CELL: u64 = DATA + 0x660;
    const CONTROL_CELL: u64 = DATA + 0x680;
    const DOWN_CELL: u64 = DATA + 0x6a0;
    for (address, bytes) in [
        (CLASS_CELL, &b"com/example/dexshared/Branches\0"[..]),
        (SIG_CELL, &b"()I\0"[..]),
        (WRONG_SIG_CELL, &b"(I)I\0"[..]),
        (UP_CELL, &b"countUp\0"[..]),
        (CONTROL_CELL, &b"control\0"[..]),
        (DOWN_CELL, &b"countDown\0"[..]),
    ] {
        guest.bridge.memory_mut().write(address, bytes).unwrap();
    }
    let resolved_class = guest.batch(&[("jni.FindClass", &[env, CLASS_CELL])])[0];
    assert_eq!(resolved_class, class);
    let resolved = guest.batch(&[
        ("jni.GetStaticMethodID", &[env, resolved_class, UP_CELL, SIG_CELL]),
        ("jni.GetStaticMethodID", &[env, resolved_class, CONTROL_CELL, SIG_CELL]),
        ("jni.GetStaticMethodID", &[env, resolved_class, DOWN_CELL, SIG_CELL]),
    ]);
    assert_eq!(resolved, registered);

    // An exact name with an unregistered signature must not resolve or run.
    assert_eq!(guest.batch(&[
        ("jni.GetStaticMethodID", &[env, resolved_class, CONTROL_CELL, WRONG_SIG_CELL]),
        ("jni.ExceptionCheck", &[env]),
    ]), [0, 1]);
    assert_eq!(guest.bridge.pending_exception(), Some(("java/lang/NoSuchMethodError", "control(I)I")));
    assert!(ledger.borrow().is_empty());
    assert_eq!(guest.batch(&[
        ("jni.ExceptionClear", &[env]),
        ("jni.ExceptionCheck", &[env]),
    ]), [0, 0]);

    // Use guest-observed handles. The guest stores full X0 results in the
    // actual existing ARM64 batch records. Two independent junk-register
    // patterns must not affect any no-input DEX execution.
    const RAW_A: [u64; 5] = [11, 22, 33, 44, 55];
    const RAW_B: [u64; 5] = [101, 202, 303, 404, 505];
    const NEGATIVE_X0: u64 = 0xffff_ffff_ffff_ffef;
    let records = |raw: [u64; 5]| {
        [0, 1, 2].map(|i| {
            [env, resolved_class, resolved[i], raw[0], raw[1], raw[2], raw[3], raw[4]]
        })
    };
    let a = records(RAW_A);
    assert_eq!(guest.batch(&[
        ("jni.CallStaticIntMethod", &a[0]),
        ("jni.CallStaticIntMethod", &a[1]),
        ("jni.CallStaticIntMethod", &a[2]),
    ]), [42, NEGATIVE_X0, 42]);
    let b = records(RAW_B);
    assert_eq!(guest.batch(&[
        ("jni.CallStaticIntMethod", &b[2]),
        ("jni.CallStaticIntMethod", &b[0]),
        ("jni.CallStaticIntMethod", &b[1]),
    ]), [42, 42, NEGATIVE_X0]);

    // Independent source/JVM values and disassembly-derived instruction
    // counts in dex_shared, not constants returned by the callbacks.
    assert_eq!(&*ledger.borrow(), &[
        ("countUp", class, RAW_A, 42, 35),
        ("control", class, RAW_A, -17, 20),
        ("countDown", class, RAW_A, 42, 43),
        ("countDown", class, RAW_B, 42, 43),
        ("countUp", class, RAW_B, 42, 35),
        ("control", class, RAW_B, -17, 20),
    ]);
    assert_eq!(guest.bridge.pending_exception(), None);
    assert_eq!(guest.totals.trap_calls, 14);
    assert_eq!(guest.totals.guest_instructions, 202);
    println!(
        "C0_JNI_RAW_DEX value_order=[42,-17,42,42,42,-17] dex_steps=[35,20,43,43,35,20] callback_count={} negative_x0={NEGATIVE_X0:#018x} guest_instructions={} trap_calls={} native_entries={} interpreter_steps={} signature_miss_cleared=true",
        ledger.borrow().len(), guest.totals.guest_instructions, guest.totals.trap_calls,
        guest.totals.native_entries, guest.totals.interpreter_steps,
    );
}

// Owned AArch64 routine: x0=real JNIEnv, x1/x2/x3=owned class/method/signature
// strings, x4/x5=stock glScissor/glClear import pointers. A 64-byte aligned
// frame saves x19..x24 and x29/LR. The guest itself loads the read-only JNI
// table and FindClass/GetStaticMethodID/CallStaticIntMethod/ExceptionCheck
// slots, forwards only its own lookup results, and saves the actual jint in
// x24. Null or pending-exception paths branch to index 50 before any GL call.
// TBZ W24,#31 at index 40 selects x=0 if nonnegative, x=2 otherwise; y=0,
// width=height=2. Actual pixel output follows from these guest GL calls.
// The host observes X0 after completion; it does not pass it into GL.
const DIRECT_JNI_GL_PC: u64 = PC + 0x2000;
const DIRECT_JNI_CLEAR_PC: u64 = PC + 0x3000;
const DIRECT_JNI_GL_WORDS: [u32; 56] = [
    0xa9bc_7bfd, 0xa901_53f3, 0xa902_5bf5, 0xa903_63f7, 0xaa00_03f3,
    0xaa02_03f4, 0xaa03_03f5, 0xaa04_03f6, 0xaa05_03f7, 0xf940_0269,
    0xf940_192a, 0xd63f_0140, 0xb400_04c0, 0xaa00_03f8, 0xaa13_03e0,
    0xaa18_03e1, 0xaa14_03e2, 0xaa15_03e3, 0xf940_0269, 0xf941_c52a,
    0xd63f_0140, 0xb400_03a0, 0xaa00_03e2, 0xaa13_03e0, 0xaa18_03e1,
    0xaa1f_03e3, 0xaa1f_03e4, 0xaa1f_03e5, 0xaa1f_03e6, 0xaa1f_03e7,
    0xf940_0269, 0xf942_052a, 0xd63f_0140, 0xaa00_03f8, 0xaa13_03e0,
    0xf940_0269, 0xf943_912a, 0xd63f_0140, 0xb500_0180, 0x5280_0000,
    0x36f8_0058, 0x5280_0040, 0x5280_0001, 0x5280_0042, 0x5280_0043,
    0xd63f_02c0, 0x5288_0000, 0xd63f_02e0, 0xaa18_03e0, 0x1400_0002,
    0x5280_0000, 0xa943_63f7, 0xa942_5bf5, 0xa941_53f3, 0xa8c4_7bfd,
    0xd65f_03c0,
];
// Tracked jni_env/version.S call shape, but directly loading ExceptionClear
// at JNIEnv slot 17 (136 bytes). No host table lookup or pending-state edit.
const DIRECT_JNI_CLEAR_WORDS: [u32; 8] = [
    0xd100_43ff, 0xf900_03fe, 0xf940_0009, 0xf940_452a,
    0xd63f_0140, 0xf940_03fe, 0x9100_43ff, 0xd65f_03c0,
];

fn direct_jni_guest_call(
    guest: &mut Guest,
    pc: u64,
    args: &[u64],
    expected_retired: u64,
    expected_traps: u64,
) -> (u64, u64, u64) {
    let before = guest.bridge.dbt_test_steps;
    let run = guest.bridge.call(pc, args, 128).unwrap();
    let after = guest.bridge.dbt_test_steps;
    let (retired, native, interpreted) = (after.0 - before.0, after.1 - before.1, after.2 - before.2);
    assert_eq!((run.instructions, run.trap_calls, retired),
               (expected_retired, expected_traps, expected_retired));
    if NATIVE {
        assert!(native > 0 && interpreted == 0, "{native}/{interpreted}");
    } else {
        assert_eq!((native, interpreted), (0, expected_retired));
    }
    guest.totals.guest_instructions += retired;
    guest.totals.trap_calls += run.trap_calls;
    guest.totals.native_entries += native;
    guest.totals.interpreter_steps += interpreted;
    (run.x0, run.instructions, run.trap_calls)
}

#[test]
fn direct_guest_jni_raw_dex_result_selects_software_clear() {
    use crate::dex::find_static_i32_method;
    use crate::dex_scalar_cfg::ScalarProgram;
    use std::{cell::RefCell, rc::Rc};

    // Explicit test-only registration of two existing genuine D8 ()I bodies.
    // This is not automatic JNI loading, APK admission, or host Java execution.
    const DEX: &[u8] = include_bytes!("../dex_shared/classes.dex");
    const CLASS: &str = "Lcom/example/dexshared/Branches;";
    const JNI_CLASS: &str = "com/example/dexshared/Branches";
    const CLASS_CELL: u64 = DATA + 0x600;
    const SIG_CELL: u64 = DATA + 0x640;
    const WRONG_SIG_CELL: u64 = DATA + 0x650;
    const UP_CELL: u64 = DATA + 0x660;
    const CONTROL_CELL: u64 = DATA + 0x680;
    const NEGATIVE_X0: u64 = 0xffff_ffff_ffff_ffef;
    let mut guest = Guest::new();
    for (pc, words) in [
        (DIRECT_JNI_GL_PC, DIRECT_JNI_GL_WORDS.as_slice()),
        (DIRECT_JNI_CLEAR_PC, DIRECT_JNI_CLEAR_WORDS.as_slice()),
    ] {
        let bytes: Vec<_> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        guest.bridge.memory_mut().map(pc, bytes.len(), Perms::READ_EXECUTE, &bytes).unwrap();
    }
    let class = guest.bridge.register_class(JNI_CLASS);
    let ledger = Rc::new(RefCell::new(Vec::new()));
    let registered: Vec<_> = [("countUp", 35u64), ("control", 20u64)]
        .into_iter()
        .map(|(name, fuel)| {
            let method = find_static_i32_method(DEX, CLASS, name).unwrap();
            let program = ScalarProgram::build(method.registers, &method.code).unwrap();
            let ledger = Rc::clone(&ledger);
            guest.bridge.register_int_method(
                JNI_CLASS, name, "()I", true,
                Box::new(move |receiver, raw_args| {
                    let args: [u64; 5] = raw_args.try_into().unwrap();
                    let run = program.run(fuel).unwrap();
                    ledger.borrow_mut().push((name, receiver, args, run.value, run.guest_steps));
                    Ok(run.value)
                }),
            )
        })
        .collect();
    // Registration handles are only checked here, never supplied to guest calls.
    assert!(class != 0 && registered[0] != 0 && registered[1] != 0 && registered[0] != registered[1]);
    for (address, bytes) in [
        (CLASS_CELL, &b"com/example/dexshared/Branches\0"[..]),
        (SIG_CELL, &b"()I\0"[..]),
        (WRONG_SIG_CELL, &b"(I)I\0"[..]),
        (UP_CELL, &b"countUp\0"[..]),
        (CONTROL_CELL, &b"control\0"[..]),
    ] {
        guest.bridge.memory_mut().write(address, bytes).unwrap();
    }

    // One persistent owned software 5x3 pbuffer, blue baseline and a fixed
    // red clear color. Static host setup never depends on a DEX/JNI result.
    let dpy = guest.batch(&[("eglGetDisplay", &[0])])[0];
    assert_ne!(dpy, 0);
    assert_eq!(guest.batch(&[
        ("eglInitialize", &[dpy, 0, 0]),
        ("eglChooseConfig", &[dpy, 0, CFG_CELL, 1, CFG_CELL + 8]),
    ]), [1, 1]);
    let cfg = guest.bridge.memory().read_u64(CFG_CELL).unwrap();
    assert_ne!(cfg, 0);
    assert_eq!(guest.bridge.memory().read_u32(CFG_CELL + 8), Ok(1));
    guest.attrs(ATTR_A, 5, 3);
    let plane = guest.batch(&[
        ("eglCreateContext", &[dpy, cfg, 0, 0]),
        ("eglCreatePbufferSurface", &[dpy, cfg, ATTR_A]),
    ]);
    assert!(plane.iter().all(|&handle| handle != 0));
    assert_eq!(guest.batch(&[("eglMakeCurrent", &[dpy, plane[1], plane[1], plane[0]])]), [1]);
    assert_eq!(guest.bridge.gles().unwrap().backend_kind(), RenderBackendKind::Software);
    assert!(guest.bridge.gles().unwrap().angle_info().is_none());
    guest.query_dimensions(dpy, plane[1], 5, 3);
    let blue = color([0, 0, 255, 255]);
    let red = color([255, 0, 0, 255]);
    assert_eq!(guest.batch(&[
        ("glDisable", &[SCISSOR]),
        ("glClearColor", &blue), ("glClear", &[COLOR]),
        ("glClearColor", &red), ("glEnable", &[SCISSOR]),
    ]), [0, 0, 0, 0, 0]);
    let readback = |guest: &mut Guest, expected: &[&str]| {
        guest.init_readback(READ_A);
        assert_eq!(guest.batch(&[
            ("glReadPixels", &[0, 0, 5, 3, 0x1908, 0x1401, READ_A]),
            ("glGetError", &[]),
        ]), [0, 0]);
        guest.readback(READ_A, expected)
    };
    let initial = readback(&mut guest, &["BBBBB", "BBBBB", "BBBBB"]);

    // Host seeds only the real JNIEnv pointer, owned strings and stock GL
    // imports. It never reads a JNI slot or forwards a class/method handle or
    // a DEX result. The guest performs those lookups and GL control itself.
    let env = guest.bridge.jni_env_ptr();
    let scissor = guest.imports["glScissor"];
    let clear = guest.imports["glClear"];
    let args = |method, sig| [env, CLASS_CELL, method, sig, scissor, clear];

    let wrong = direct_jni_guest_call(
        &mut guest, DIRECT_JNI_GL_PC, &args(CONTROL_CELL, WRONG_SIG_CELL), 30, 2,
    );
    assert_eq!(wrong.0, 0);
    assert_eq!(guest.bridge.pending_exception(),
               Some(("java/lang/NoSuchMethodError", "control(I)I")));
    assert!(ledger.borrow().is_empty());
    let refused = readback(&mut guest, &["BBBBB", "BBBBB", "BBBBB"]);
    let cleared = direct_jni_guest_call(&mut guest, DIRECT_JNI_CLEAR_PC, &[env], 9, 1);
    assert_eq!(cleared.0, 0);
    assert_eq!(guest.bridge.pending_exception(), None);

    let positive = direct_jni_guest_call(
        &mut guest, DIRECT_JNI_GL_PC, &args(UP_CELL, SIG_CELL), 60, 6,
    );
    assert_eq!(positive.0, 42);
    assert_eq!(guest.bridge.pending_exception(), None);
    assert_eq!(&*ledger.borrow(), &[("countUp", class, [0; 5], 42, 35)]);
    let first = readback(&mut guest, &["RRBBB", "RRBBB", "BBBBB"]);

    let negative = direct_jni_guest_call(
        &mut guest, DIRECT_JNI_GL_PC, &args(CONTROL_CELL, SIG_CELL), 61, 6,
    );
    assert_eq!(negative.0, NEGATIVE_X0);
    assert_eq!(guest.bridge.pending_exception(), None);
    assert_eq!(&*ledger.borrow(), &[
        ("countUp", class, [0; 5], 42, 35),
        ("control", class, [0; 5], -17, 20),
    ]);
    let second = readback(&mut guest, &["RRRRB", "RRRRB", "BBBBB"]);

    assert_eq!(guest.batch(&[
        ("glDisable", &[SCISSOR]),
        ("eglMakeCurrent", &[dpy, 0, 0, 0]),
        ("eglDestroySurface", &[dpy, plane[1]]),
        ("eglDestroyContext", &[dpy, plane[0]]),
        ("eglTerminate", &[dpy]),
    ]), [0, 1, 1, 1, 1]);
    assert_eq!(guest.bridge.gles().unwrap().surface_dimensions(), None);
    println!(
        concat!(
            "C0_DIRECT_JNI_GL {{\"initial\":\"{}\",\"refused\":\"{}\",\"positive\":\"{}\",\"negative\":\"{}\",",
            "\"x0\":[{},\"{:#018x}\"],\"dex_steps\":[35,20],\"arm_retired\":[{},{},{},{}],",
            "\"arm_traps\":[{},{},{},{}],\"guest_instructions\":{},\"trap_calls\":{},\"native_entries\":{},",
            "\"interpreter_steps\":{},\"callback_count\":{},\"pixel_guards\":true,\"guest_jni_table_and_sign\":true}}"
        ),
        initial, refused, first, second, positive.0, negative.0, wrong.1, cleared.1, positive.1, negative.1,
        wrong.2, cleared.2, positive.2, negative.2, guest.totals.guest_instructions, guest.totals.trap_calls,
        guest.totals.native_entries, guest.totals.interpreter_steps, ledger.borrow().len(),
    );
}

// Two test-owned AArch64 routines for the bridge's synchronous modeled child.
// Control record offsets: row pointer 0, seed W 8, child TP 16,
// initial TLS pair 24, mutated/reread pair 32, pthread ID 40, joined pointer 48.
// The child uses MRS TPIDR_EL0, loads its actual template/BSS at TP+32/+36,
// writes two RGBA8 pixels into the persistent caller row, mutates its own TLS
// to 101/204, rereads and records them, and returns the caller row pointer.
// No TLS/stack pointer is returned to the parent.
const TLS_PIXEL_CHILD_PC: u64 = PC + 0x4000;
const TLS_PIXEL_PARENT_PC: u64 = PC + 0x5000;
const TLS_PIXEL_CHILD_WORDS: [u32; 22] = [
    0xd53b_d048, 0x2944_0901, 0xf900_0808, 0x2903_0801, 0xb940_0803,
    0xf940_0009, 0x0b03_0024, 0x5318_5c45, 0x2a05_0084, 0x52bf_e006,
    0x2a06_0084, 0xb900_0124, 0x1100_0484, 0x1144_4084, 0xb900_0524,
    0x5280_0ca1, 0x5280_1982, 0x2904_0901, 0x2944_0901, 0x2904_0801,
    0xaa09_03e0, 0xd65f_03c0,
];
// Parent: x0=control, x1=child entry, x2=create, x3=join, x4=TexSubImage2D.
// Save x19..24/x29/LR in a 64-byte frame, reserve another 16-byte aligned
// outgoing slot. Check create/join success and joined row == caller row;
// failures branch to index 36 before any GL call. The actual joined pointer
// is stored at outgoing [SP] as the ninth texture argument; level 0, x=0,
// y=1, w=2, h=1, RGBA/UNSIGNED_BYTE. Return joined pointer, restore the frame.
const TLS_PIXEL_PARENT_WORDS: [u32; 43] = [
    0xa9bc_7bfd, 0xa901_53f3, 0xa902_5bf5, 0xa903_63f7, 0xd100_43ff,
    0xaa00_03f3, 0xaa01_03f4, 0xaa02_03f5, 0xaa03_03f6, 0xaa04_03f7,
    0x9100_a260, 0xaa1f_03e1, 0xaa14_03e2, 0xaa13_03e3, 0xd63f_02a0,
    0x3500_02a0, 0xf940_1660, 0x9100_c261, 0xd63f_02c0, 0x3500_0220,
    0xf940_1a78, 0xf940_0268, 0xeb08_031f, 0x5400_01a1, 0xf900_03f8,
    0x5281_bc20, 0x5280_0001, 0x5280_0002, 0x5280_0023, 0x5280_0044,
    0x5280_0025, 0x5283_2106, 0x5282_8027, 0xd63f_02e0, 0xaa18_03e0,
    0x1400_0002, 0x5280_0000, 0x9100_43ff, 0xa943_63f7, 0xa942_5bf5,
    0xa941_53f3, 0xa8c4_7bfd, 0xd65f_03c0,
];

#[test]
fn cooperative_child_tls_joined_row_updates_software_texture() {
    // Existing test-only ET_DYN pair, unchanged: helper PT_TLS has a u32
    // template 10, four zero-filled BSS bytes, 32-byte alignment.
    let (helper, app) = super::tests::build_two_dso_bionic_jni_pair();
    let mut bridge = BionicJniBridge::link(&[("libhelper.so", &helper), ("libapp.so", &app)]).unwrap();
    for (pc, words) in [
        (PC, WORDS.as_slice()),
        (MAILBOX_BATCH9_PC, MAILBOX_BATCH9_WORDS.as_slice()),
        (TLS_PIXEL_CHILD_PC, TLS_PIXEL_CHILD_WORDS.as_slice()),
        (TLS_PIXEL_PARENT_PC, TLS_PIXEL_PARENT_WORDS.as_slice()),
    ] {
        let code: Vec<_> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        bridge.memory_mut().map(pc, code.len(), Perms::READ_EXECUTE, &code).unwrap();
    }
    bridge.memory_mut().map(DATA, 4096, Perms::READ_WRITE, &[]).unwrap();
    let mut guest = Guest {
        bridge, imports: BionicJniBridge::bionic_imports(), totals: Totals::default(),
    };

    const INITIAL_CELL: u64 = DATA + 0xc20;
    const ROW_CELL: u64 = DATA + 0xd20;
    const CTRL_CELL: u64 = DATA + 0xe20;
    const CTRL_BYTES: usize = 56;
    const ROW_BYTES: usize = 8;
    const INITIAL: [u8; 16] = [
        17, 34, 51, 255, 68, 85, 102, 128,
        119, 136, 153, 64, 170, 187, 204, 32,
    ];
    // Independent literal expected frames. Row 0 (increasing guest y) is
    // unchanged in both; row 1 comes from the child, not host pixel copying.
    const SEED5_FRAME: [u8; 16] = [
        17, 34, 51, 255, 68, 85, 102, 128,
        15, 0, 0, 255, 16, 0, 17, 255,
    ];
    const SEED25_FRAME: [u8; 16] = [
        17, 34, 51, 255, 68, 85, 102, 128,
        35, 0, 0, 255, 36, 0, 17, 255,
    ];

    let parent_tp = guest.bridge.thread_pointer().unwrap();
    let parent_tid = guest.bridge.tid();
    assert_eq!(guest.bridge.memory().read_u32(parent_tp + 32), Ok(10));
    assert_eq!(guest.bridge.memory().read_u32(parent_tp + 36), Ok(0));
    // Same parent TLS sentinels as the existing cooperative TLS control.
    guest.bridge.memory_mut().write_u32(parent_tp + 32, 41).unwrap();
    guest.bridge.memory_mut().write_u32(parent_tp + 36, 102).unwrap();

    // Static initial 2x2 software texture/FBO setup only. The new parent
    // later uses the guest-returned row pointer, never this initial buffer.
    guest.bridge.memory_mut().write(INITIAL_CELL - GUARD as u64, &[FILL; MAILBOX_GUARD_BYTES]).unwrap();
    guest.bridge.memory_mut().write(INITIAL_CELL, &INITIAL).unwrap();
    let dpy = guest.batch(&[("eglGetDisplay", &[0])])[0];
    assert_ne!(dpy, 0);
    assert_eq!(guest.batch(&[
        ("eglInitialize", &[dpy, 0, 0]),
        ("eglChooseConfig", &[dpy, 0, CFG_CELL, 1, CFG_CELL + 8]),
    ]), [1, 1]);
    let cfg = guest.bridge.memory().read_u64(CFG_CELL).unwrap();
    assert_ne!(cfg, 0);
    assert_eq!(guest.bridge.memory().read_u32(CFG_CELL + 8), Ok(1));
    guest.attrs(ATTR_A, 2, 2);
    let plane = guest.batch(&[
        ("eglCreateContext", &[dpy, cfg, 0, 0]),
        ("eglCreatePbufferSurface", &[dpy, cfg, ATTR_A]),
    ]);
    assert!(plane.iter().all(|&handle| handle != 0));
    assert_eq!(guest.batch(&[("eglMakeCurrent", &[dpy, plane[1], plane[1], plane[0]])]), [1]);
    assert_eq!(guest.bridge.gles().unwrap().backend_kind(), RenderBackendKind::Software);
    assert!(guest.bridge.gles().unwrap().angle_info().is_none());
    guest.query_dimensions(dpy, plane[1], 2, 2);
    assert_eq!(guest.batch(&[("glGenTextures", &[1, MAILBOX_TEX])]), [0]);
    let texture = u64::from(guest.bridge.memory().read_u32(MAILBOX_TEX).unwrap());
    assert_ne!(texture, 0);
    assert_eq!(guest.batch(&[("glBindTexture", &[0x0de1, texture])]), [0]);
    assert_eq!(mailbox_batch9(&mut guest, &[
        ("glGetError", &[]),
        ("glTexImage2D", &[0x0de1, 0, 0x1908, 2, 2, 0, 0x1908, 0x1401, INITIAL_CELL]),
    ]), [0, 0]);
    assert_eq!(guest.batch(&[("glGetError", &[]), ("glGenFramebuffers", &[1, MAILBOX_FBO])]), [0, 0]);
    let fbo = u64::from(guest.bridge.memory().read_u32(MAILBOX_FBO).unwrap());
    assert_ne!(fbo, 0);
    assert_eq!(guest.batch(&[
        ("glBindFramebuffer", &[0x8d40, fbo]),
        ("glFramebufferTexture2D", &[0x8d40, 0x8ce0, 0x0de1, texture, 0]),
    ]), [0, 0]);
    let readback = |guest: &mut Guest, expected: &[u8; 16]| {
        guest.init_readback(READ_A);
        assert_eq!(guest.batch(&[
            ("glCheckFramebufferStatus", &[0x8d40]),
            ("glReadPixels", &[0, 0, 2, 2, 0x1908, 0x1401, READ_A]),
            ("glGetError", &[]),
        ]), [0x8cd5, 0, 0]);
        let mut got = [0; SCRATCH];
        guest.bridge.memory().read(READ_A - GUARD as u64, &mut got).unwrap();
        assert_eq!(&got[..GUARD], &[FILL; GUARD]);
        assert!(got[GUARD + 16..].iter().all(|&byte| byte == FILL));
        let frame: [u8; 16] = got[GUARD..GUARD + 16].try_into().unwrap();
        assert_eq!(&frame, expected);
        frame
    };
    let initial_seen = readback(&mut guest, &INITIAL);
    mailbox_guarded_bytes(&guest, INITIAL_CELL, &INITIAL);

    let mapped = (guest.bridge.memory().mapped_bytes(), guest.bridge.memory().region_count());
    let resources = (guest.bridge.live_alloc_count(), guest.bridge.live_alloc_bytes(),
                     guest.bridge.active_thread_count(), guest.bridge.running_children);
    assert_eq!((resources.2, resources.3), (0, 0));
    let create = guest.imports["pthread_create"];
    let join = guest.imports["pthread_join"];
    let subimage = guest.imports["glTexSubImage2D"];
    let mut child_tps = Vec::new();
    let mut child_ids = Vec::new();
    let mut ledger_pairs = Vec::new();
    let mut returned = Vec::new();
    let mut rows = Vec::new();
    let mut frames = Vec::new();
    let mut calls = Vec::new();

    for (seed, expected) in [(5u32, SEED5_FRAME), (25u32, SEED25_FRAME)] {
        // Both regions belong to the caller for the entire synchronous child
        // lifetime. Only seed/row address and guard bytes are written by host.
        guest.bridge.memory_mut().write(
            ROW_CELL - GUARD as u64, &[FILL; 2 * GUARD + ROW_BYTES],
        ).unwrap();
        guest.bridge.memory_mut().write(
            CTRL_CELL - GUARD as u64, &[FILL; 2 * GUARD + CTRL_BYTES],
        ).unwrap();
        guest.bridge.memory_mut().write_u64(CTRL_CELL, ROW_CELL).unwrap();
        guest.bridge.memory_mut().write_u32(CTRL_CELL + 8, seed).unwrap();

        let before = guest.bridge.dbt_test_steps;
        let run = guest.bridge.call(
            TLS_PIXEL_PARENT_PC, &[CTRL_CELL, TLS_PIXEL_CHILD_PC, create, join, subimage], 128,
        ).unwrap();
        let after = guest.bridge.dbt_test_steps;
        let (retired, native, interpreted) = (after.0 - before.0, after.1 - before.1, after.2 - before.2);
        // 42 successful parent words, 22 nested child words and three traps.
        assert_eq!((run.x0, run.instructions, run.trap_calls, retired), (ROW_CELL, 67, 3, 67));
        if NATIVE {
            assert!(native > 0 && interpreted == 0, "{native}/{interpreted}");
        } else {
            assert_eq!((native, interpreted), (0, 67));
        }
        guest.totals.guest_instructions += retired;
        guest.totals.trap_calls += run.trap_calls;
        guest.totals.native_entries += native;
        guest.totals.interpreter_steps += interpreted;
        calls.push((run.instructions, run.trap_calls));

        let mut ctl = [0; 2 * GUARD + CTRL_BYTES];
        guest.bridge.memory().read(CTRL_CELL - GUARD as u64, &mut ctl).unwrap();
        assert_eq!(&ctl[..GUARD], &[FILL; GUARD]);
        assert_eq!(&ctl[GUARD + CTRL_BYTES..], &[FILL; GUARD]);
        let ctl = &ctl[GUARD..GUARD + CTRL_BYTES];
        let at64 = |off: usize| u64::from_le_bytes(ctl[off..off + 8].try_into().unwrap());
        let at32 = |off: usize| u32::from_le_bytes(ctl[off..off + 4].try_into().unwrap());
        let child_tp = at64(16);
        let child_id = at64(40);
        let joined = at64(48);
        assert_eq!(at64(0), ROW_CELL);
        assert_eq!(at32(8), seed);
        assert_eq!(&ctl[12..16], &[FILL; 4]);
        assert_eq!((at32(24), at32(28)), (10, 0));
        assert_eq!((at32(32), at32(36)), (101, 204));
        assert!(child_tp != 0 && child_tp != parent_tp && !child_tps.contains(&child_tp));
        assert!(child_id != 0 && child_id != parent_tid && !child_ids.contains(&child_id));
        assert_eq!((joined, run.x0), (ROW_CELL, ROW_CELL));
        ledger_pairs.push([at32(24), at32(28), at32(32), at32(36)]);
        child_tps.push(child_tp);
        child_ids.push(child_id);
        returned.push(joined);

        let mut row = [0; 2 * GUARD + ROW_BYTES];
        guest.bridge.memory().read(ROW_CELL - GUARD as u64, &mut row).unwrap();
        assert_eq!(&row[..GUARD], &[FILL; GUARD]);
        assert_eq!(&row[GUARD + ROW_BYTES..], &[FILL; GUARD]);
        let row: [u8; ROW_BYTES] = row[GUARD..GUARD + ROW_BYTES].try_into().unwrap();
        assert_eq!(row.as_slice(), &expected[8..]);
        rows.push(row);

        // The modeled child is already finished and joined. Its TLS/stack
        // resources are reclaimed while the parent TLS and caller row remain.
        // There is no claim that the joined bookkeeping record was erased.
        assert_eq!((guest.bridge.thread_pointer(), guest.bridge.tid()), (Some(parent_tp), parent_tid));
        assert_eq!(guest.bridge.memory().read_u32(parent_tp + 32), Ok(41));
        assert_eq!(guest.bridge.memory().read_u32(parent_tp + 36), Ok(102));
        assert!(guest.bridge.memory().ensure_unmapped(child_tp, 40).is_ok());
        assert_eq!((guest.bridge.memory().mapped_bytes(), guest.bridge.memory().region_count()), mapped);
        assert_eq!((guest.bridge.live_alloc_count(), guest.bridge.live_alloc_bytes(),
                    guest.bridge.active_thread_count(), guest.bridge.running_children), resources);
        assert_eq!((run.live_alloc_count, run.live_alloc_bytes), (resources.0, resources.1));

        // No host upload of this row or pointer: parent already updated the
        // live texture using the guest-observed pthread_join result.
        frames.push(readback(&mut guest, &expected));
        mailbox_guarded_bytes(&guest, INITIAL_CELL, &INITIAL);
    }
    assert_eq!(child_tps.len(), 2);
    assert_eq!(guest.batch(&[
        ("glBindFramebuffer", &[0x8d40, 0]),
        ("glDeleteFramebuffers", &[1, MAILBOX_FBO]),
        ("glDeleteTextures", &[1, MAILBOX_TEX]),
        ("glGetError", &[]),
        ("eglMakeCurrent", &[dpy, 0, 0, 0]),
        ("eglDestroySurface", &[dpy, plane[1]]),
        ("eglDestroyContext", &[dpy, plane[0]]),
        ("eglTerminate", &[dpy]),
    ]), [0, 0, 0, 0, 1, 1, 1, 1]);
    assert_eq!(guest.bridge.gles().unwrap().surface_dimensions(), None);
    println!(
        concat!(
            "C0_TLS_JOIN_PIXELS {{\"initial\":{:?},\"frames\":{:?},\"child_rows\":{:?},",
            "\"initial_and_reread_tls\":{:?},\"child_tps\":{:?},\"child_ids\":{:?},\"joined_ptrs\":{:?},",
            "\"parent_tls\":[41,102],\"nested_arm_retired_traps\":{:?},\"guest_instructions\":{},",
            "\"trap_calls\":{},\"native_entries\":{},\"interpreter_steps\":{},\"resource_cleanup\":true,",
            "\"guards\":true,\"modeled_synchronous_child\":true}}"
        ),
        initial_seen, frames, rows, ledger_pairs, child_tps, child_ids, returned,
        calls.iter().map(|&(retired, traps)| [retired, traps]).collect::<Vec<_>>(),
        guest.totals.guest_instructions, guest.totals.trap_calls,
        guest.totals.native_entries, guest.totals.interpreter_steps,
    );
}
