//! Compare identical compiled owned C with the old and fixed software bridge.
use super::*;
use crate::guest_gles_bridge::{GL_TEXTURE_MAX_LOD, GL_TEXTURE_MIN_LOD, RenderBackendKind};

const DATA: u64 = 0x5100_0000;
const INITIAL: u64 = DATA;
const REPLACED: u64 = DATA + 0x040;
const PADDED: u64 = DATA + 0x080;
const PEER: u64 = DATA + 0x0c0;
const FLOAT: u64 = DATA + 0x100;
const READ: u64 = DATA + 0x140;
const R: [u8; 4] = [255, 0, 0, 255];
const G: [u8; 4] = [0, 255, 0, 255];
const B: [u8; 4] = [0, 0, 255, 255];
const O: [u8; 4] = [170, 85, 4, 255];
const DEFAULT_LOD: [f32; 2] = [-1000.0, 1000.0];
const CUSTOM_LOD: [f32; 2] = [-2.5, 6.25];
const DEFAULT_FILTER_WRAP: [u32; 4] = [0x2600, 0x2600, 0x812f, 0x812f];
const CUSTOM_FILTER_WRAP: [u32; 4] = [0x2601, 0x2601, 0x2901, 0x2901];

#[derive(Debug, PartialEq)]
struct TextureSample {
    id: u32,
    lod: [f32; 2],
    filter_wrap: [u32; 4],
    base: (u32, u32, Vec<u8>),
    mip1: Option<(u32, u32, Vec<u8>)>,
}

struct Guest {
    bridge: BionicJniBridge,
    traps: u64,
}

impl Guest {
    fn new(elf: &[u8]) -> Self {
        let mut bridge = BionicJniBridge::link_with_aapcs64_gl_clear_color_and_tex_parameter_f(&[
            ("libownedredefine.so", elf)
        ]).unwrap();
        bridge.memory_mut().map(DATA, 4096, Perms::READ_WRITE, &[]).unwrap();
        let mut guest = Self { bridge, traps: 0 };
        guest.data(INITIAL, &R.repeat(4));
        guest.data(REPLACED, &[G, G, B, G, G, B].concat());
        let padding = [0x34, 0x56, 0x78, 0x90];
        guest.data(PADDED, &[B, B, G, padding, B, B, G].concat());
        guest.data(PEER, &O);
        guest
    }

    fn data(&mut self, addr: u64, bytes: &[u8]) {
        self.bridge.memory_mut().write(addr, bytes).unwrap();
    }

    fn call(&mut self, name: &str, args: &[u64], traps: u64) -> u64 {
        let entry = self.bridge.lookup_symbol(name).unwrap();
        let outcome = self.bridge.call(entry, args, 300).unwrap();
        assert_eq!(outcome.trap_calls, traps, "{name}");
        self.traps += traps;
        outcome.x0
    }

    fn error(&mut self) -> u64 {
        self.call("fx_error", &[], 1)
    }

    fn create(&mut self, w: u64, h: u64, bytes: u64) -> u64 {
        let name = self.call("fx_create_texture", &[w, h, bytes], 3);
        assert_ne!(name, 0);
        assert_eq!(self.error(), 0);
        name
    }

    fn set_lod(&mut self, pname: u32, value: f32) {
        self.bridge.memory_mut().write_u32(FLOAT, value.to_bits()).unwrap();
        assert_eq!(self.call("fx_set_lod", &[u64::from(pname), FLOAT], 1), 0);
        assert_eq!(self.error(), 0);
    }

    fn bind(&mut self, name: u64) {
        assert_eq!(self.call("fx_bind_texture", &[name], 1), 0);
        assert_eq!(self.error(), 0);
    }

    fn redefine(&mut self, w: u64, h: u64, src: u64) -> u64 {
        self.call("fx_redefine", &[w, h, src], 1);
        self.error()
    }

    fn generate(&mut self) {
        self.call("fx_generate", &[], 1);
        assert_eq!(self.error(), 0);
    }

    fn sample(&self, name: u64) -> TextureSample {
        let id = self.bridge.gl_tex_map[&(name as u32)];
        let gl = self.bridge.gles().unwrap();
        let p = gl.texture_test_params(id);
        let filter_wrap = [p.min_filter as u32, p.mag_filter as u32, p.wrap_s as u32, p.wrap_t as u32];
        TextureSample {
            id,
            lod: gl.texture_lod_bounds(id).unwrap(),
            filter_wrap,
            base: gl.read_mipmap_level_rgba8(id, 0).unwrap(),
            mip1: gl.read_mipmap_level_rgba8(id, 1).ok(),
        }
    }

    fn bound(&self) -> Option<u32> {
        self.bridge.gles().unwrap().bound_texture_on_unit(0).unwrap()
    }

    fn read_fbo(&mut self, w: u32, h: u32, expected: &[u8]) -> String {
        assert_eq!(self.call("fx_fbo_status", &[], 1), 0x8cd5);
        assert_eq!(self.bridge.gles().unwrap().active_target_dimensions().unwrap(), (w, h));
        let guard = 0x51;
        self.data(READ - 4, &[guard; 40]);
        assert_eq!(self.call("fx_read_fbo", &[u64::from(w), u64::from(h), READ], 2), 0);
        let n = (w * h * 4) as usize;
        let mut bytes = [0; 40];
        self.bridge.memory().read(READ - 4, &mut bytes).unwrap();
        assert_eq!(&bytes[..4], &[guard; 4]);
        assert!(bytes[4 + n..].iter().all(|&b| b == guard));
        assert_eq!(&bytes[4..4 + n], expected);
        bytes[4..4 + n].chunks_exact(4).map(|rgba| {
            if rgba == R { 'R' } else if rgba == G { 'G' } else if rgba == B { 'B' }
            else { panic!("unexpected owned pixel {rgba:?}") }
        }).collect()
    }
}

#[test]
#[ignore = "compile owned freestanding AArch64 C via fixtures/arm_egl_tex_redefine/probe.py"]
fn owned_software_tex_redefinition() {
    let elf = std::fs::read(std::env::var_os("A64_OWNED_TEX_REDEFINE_ELF").unwrap()).unwrap();
    let before_mode = std::env::var("A64_OWNED_TEX_REDEFINE_MODE").unwrap() == "baseline";
    let mut g = Guest::new(&elf);
    let name = g.create(2, 2, INITIAL);
    let peer = g.create(1, 1, PEER);
    let independent = g.sample(peer);
    assert_eq!(independent.base, (1, 1, O.to_vec()));
    assert_eq!(independent.lod, DEFAULT_LOD);
    let renderer = g.bridge.gles().unwrap();
    assert_eq!(renderer.backend_kind(), RenderBackendKind::Software);
    assert!(renderer.angle_info().is_none());
    g.bind(name);
    g.set_lod(GL_TEXTURE_MIN_LOD, CUSTOM_LOD[0]);
    g.set_lod(GL_TEXTURE_MAX_LOD, CUSTOM_LOD[1]);
    assert_eq!(g.call("fx_set_filter_and_wrap", &[], 4), 0);
    assert_eq!(g.error(), 0);
    g.generate();
    let fbo = g.call("fx_attach_new_fbo", &[name], 3);
    assert_ne!(fbo, 0);
    let before = g.sample(name);
    assert_eq!(before.lod, CUSTOM_LOD);
    assert_eq!(before.filter_wrap, CUSTOM_FILTER_WRAP);
    assert_eq!(before.mip1, Some((1, 1, R.to_vec())));
    assert_eq!(g.bound(), Some(before.id));
    let first_pixels = g.read_fbo(2, 2, &R.repeat(4));

    assert_eq!(g.redefine(3, 2, REPLACED), 0);
    let after = g.sample(name);
    assert_eq!(after.base, (3, 2, [G, G, B, G, G, B].concat()));
    assert_eq!(g.sample(peer), independent);
    let second_pixels;
    let padded_pixels;
    let generated;
    let invalid = if before_mode {
        assert_ne!(after.id, before.id);
        assert_eq!(g.bound(), Some(before.id));
        assert_eq!(after.lod, DEFAULT_LOD);
        assert_eq!(after.filter_wrap, DEFAULT_FILTER_WRAP);
        assert_eq!(after.mip1, None);
        second_pixels = g.read_fbo(2, 2, &R.repeat(4));
        padded_pixels = None;
        generated = None;
        g.bind(name);
        assert_eq!(g.bound(), Some(after.id));
        None
    } else {
        assert_eq!(after.id, before.id);
        assert_eq!(g.bound(), Some(before.id));
        assert_eq!(after.lod, CUSTOM_LOD);
        assert_eq!(after.filter_wrap, CUSTOM_FILTER_WRAP);
        // Only level zero was specified. The explicitly generated old level
        // stays allocated until GenerateMipmap is actually invoked again.
        assert_eq!(after.mip1, before.mip1);
        second_pixels = g.read_fbo(3, 2, &[G, G, B, G, G, B].concat());
        g.generate();
        let mip = g.sample(name).mip1.unwrap();
        assert_eq!(mip, (1, 1, G.to_vec()));
        generated = Some(mip.2);

        g.call("fx_unpack", &[8], 1);
        assert_eq!(g.error(), 0);
        assert_eq!(g.redefine(3, 2, PADDED), 0);
        padded_pixels = Some(g.read_fbo(3, 2, &[B, B, G, B, B, G].concat()));
        let stable = g.sample(name);
        assert_eq!(stable.id, before.id);
        assert_eq!(stable.lod, CUSTOM_LOD);
        assert_eq!(stable.filter_wrap, CUSTOM_FILTER_WRAP);
        let bad_width = g.redefine(u32::MAX as u64, 2, REPLACED);
        assert_eq!(bad_width, 0x0502);
        assert_eq!(g.sample(name), stable);
        assert_eq!(g.bound(), Some(before.id));
        g.call("fx_bad_border", &[3, 2, REPLACED], 1);
        let bad_border = g.error();
        assert_eq!(bad_border, 0x0501);
        assert_eq!(g.sample(name), stable);
        g.read_fbo(3, 2, &[B, B, G, B, B, G].concat());
        assert_eq!(g.sample(peer), independent);

        g.call("fx_delete_texture", &[name], 1);
        assert_eq!(g.error(), 0);
        assert_eq!(g.bound(), None);
        assert!(!g.bridge.gl_tex_map.contains_key(&(name as u32)));
        assert!(g.bridge.gles().unwrap().texture_lod_bounds(before.id).is_err());
        assert_ne!(g.call("fx_fbo_status", &[], 1), 0x8cd5);
        let fresh_name = g.create(1, 1, PEER);
        let fresh = g.sample(fresh_name);
        assert_ne!(fresh_name, name);
        assert_ne!(fresh.id, before.id);
        assert_eq!(fresh.lod, DEFAULT_LOD);
        assert_eq!(fresh.filter_wrap, DEFAULT_FILTER_WRAP);
        assert_eq!(fresh.mip1, None);
        assert_eq!(g.sample(peer), independent);
        Some([bad_width, bad_border])
    };

    let (instructions, native, fallback) = g.bridge.dbt_test_steps;
    assert!(instructions > g.traps);
    if cfg!(all(windows, target_arch = "x86_64")) {
        assert!(native > 0);
    } else {
        assert_eq!((native, fallback), (0, instructions));
    }
    let mode = if before_mode { "baseline" } else { "fixed" };
    let optional_string = |v: Option<String>| v.map_or("null".to_owned(), |v| format!("\"{v}\""));
    let optional_bytes = |v: Option<Vec<u8>>| v.map_or("null".to_owned(), |v| format!("{v:?}"));
    let invalid = invalid.map_or("null".to_owned(), |v| format!("{v:?}"));
    println!(
        "\nEGL_WAVE30_PROOF {{\"mode\":\"{mode}\",\"old_id\":{},\"new_id\":{},\
         \"old_lod\":{:?},\"new_lod\":{:?},\"old_filter_wrap\":{:?},\"new_filter_wrap\":{:?},\
         \"first_fbo_pixels\":\"{first_pixels}\",\"second_fbo_pixels\":\"{second_pixels}\",\
         \"padded_fbo_pixels\":{},\"mip1_after_redefine\":{},\"mip1_after_generate\":{},\
         \"invalid\":{invalid},\"dbt\":{:?},\"angle_tested\":false,\"mip_sampling_tested\":false}}",
        before.id, after.id, before.lod, after.lod, before.filter_wrap, after.filter_wrap,
        optional_string(padded_pixels), optional_bytes(after.mip1.map(|m| m.2)),
        optional_bytes(generated), [instructions, native, fallback, g.traps],
    );
}
