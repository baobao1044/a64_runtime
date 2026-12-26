use a64_runtime::{
    guest_gles_bridge::{
        ANativeWindow, AngleBackend, BlendFactor, BufferTarget, CullMode, DepthFunc, DrawMode,
        EGL_ALPHA_SIZE, EGL_BAD_ACCESS, EGL_BAD_ATTRIBUTE, EGL_BAD_CONTEXT,
        EGL_BAD_CURRENT_SURFACE, EGL_BAD_DISPLAY, EGL_BLUE_SIZE, EGL_DEFAULT_DISPLAY,
        EGL_DEPTH_SIZE, EGL_GREEN_SIZE, EGL_HEIGHT, EGL_NOT_INITIALIZED, EGL_RED_SIZE,
        EGL_RENDERABLE_TYPE, EGL_STENCIL_SIZE, EGL_SUCCESS, EGL_WIDTH, EglCommand,
        EglCommandResult, FramebufferAttachment, FramebufferStatus, FramebufferTarget, FrontFace,
        GL_BACK, GL_COLOR, GL_COLOR_ATTACHMENT0, GL_DEPTH, GL_EXTENSIONS, GL_INVALID_ENUM,
        GL_INVALID_INDEX, GL_INVALID_OPERATION, GL_INVALID_VALUE, GL_NO_ERROR, GL_NONE,
        GL_PACK_ALIGNMENT, GL_SYNC_FLUSH_COMMANDS_BIT, GL_TEXTURE_MAG_FILTER, GL_TEXTURE_MAX_LOD,
        GL_TEXTURE_MIN_FILTER, GL_TEXTURE_WRAP_S, GL_TEXTURE_WRAP_T, GlesCap, GlesCommand,
        GlesCommandResult, GlesError, GlesStringName, GuestGlesContext, IndexType, InputEvent,
        InputEventQueue, IntAttribType, KeyAction, RenderBackendKind, RenderbufferFormat,
        ShaderKind, StencilFunc, StencilOp, SurfaceFormat, SurfaceState, SyncStatus, TextureFilter,
        TextureParams, TextureStorageFormat, TextureWrap, TouchAction, UiBox, draw_spinner_rgba8,
        draw_text_rgba8, encode_framebuffer_bmp, encode_framebuffer_ppm, fill_rect_rgba8,
        probe_angle, probe_angle_from_dir, render_ui_boxes_rgba8, stroke_rect_rgba8,
    },
    guest_mem::{GuestMemory, Perms},
};
use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError};

// Krita's ANGLE 2.1.0 D3D11 build is not safe with concurrent live EGLContexts across threads.
static ANGLE_TEST_LOCK: Mutex<()> = Mutex::new(());

fn lock_angle_test() -> MutexGuard<'static, ()> {
    ANGLE_TEST_LOCK
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

fn f32s_to_bytes(vals: &[f32]) -> Vec<u8> {
    vals.iter().flat_map(|f| f.to_le_bytes()).collect()
}

fn u16s_to_bytes(vals: &[u16]) -> Vec<u8> {
    vals.iter().flat_map(|v| v.to_le_bytes()).collect()
}

fn u32s_to_bytes(vals: &[u32]) -> Vec<u8> {
    vals.iter().flat_map(|v| v.to_le_bytes()).collect()
}

fn pixel_at(fb: &[u8], width: u32, x: u32, y: u32) -> [u8; 4] {
    let off = ((y * width + x) * 4) as usize;
    [fb[off], fb[off + 1], fb[off + 2], fb[off + 3]]
}

fn setup_basic_program(gl: &mut GuestGlesContext, mem: &mut GuestMemory) -> u32 {
    let vs = b"#version 300 es\nlayout(location=0) in vec2 a_pos;\nvoid main() { gl_Position = vec4(a_pos, 0.0, 1.0); }\n";
    let fs = b"#version 300 es\nprecision mediump float;\nuniform vec4 u_color;\nout vec4 o_col;\nvoid main() { o_col = u_color; }\n";
    mem.map(0x1_0000, vs.len(), Perms::READ, vs).unwrap();
    mem.map(0x1_1000, fs.len(), Perms::READ, fs).unwrap();
    let vs_id = gl
        .compile_shader(mem, ShaderKind::Vertex, 0x1_0000, vs.len())
        .unwrap();
    let fs_id = gl
        .compile_shader(mem, ShaderKind::Fragment, 0x1_1000, fs.len())
        .unwrap();
    assert!(gl.shader_compile_status(vs_id).unwrap());
    assert!(gl.shader_compile_status(fs_id).unwrap());
    let prog = gl.create_program(vs_id, fs_id).unwrap();
    assert!(gl.program_link_status(prog).unwrap());
    gl.use_program(prog).unwrap();
    prog
}

#[test]
fn software_geometric_triangle_and_indexed_quad_readback() {
    let mut mem = GuestMemory::new();
    let mut gl = GuestGlesContext::new();
    assert_eq!(gl.backend_kind(), RenderBackendKind::Software);
    gl.create_surface(16, 16).unwrap();
    setup_basic_program(&mut gl, &mut mem);

    // Lower-left triangle in NDC covering (0,0), (15,0), (0,15) — leaves top-right (15,15) untouched.
    let tri_verts = f32s_to_bytes(&[-1.0, -1.0, 1.0, -1.0, -1.0, 1.0]);
    mem.map(0x2_0000, tri_verts.len(), Perms::READ, &tri_verts)
        .unwrap();
    mem.map(0x3_0000, 16 * 16 * 4, Perms::READ_WRITE, &[])
        .unwrap();

    let vbo = gl
        .upload_buffer(&mem, 0x2_0000, tri_verts.len(), 8)
        .unwrap();
    gl.bind_buffer(vbo).unwrap();
    gl.vertex_attrib_pointer(0, 2, 8, 0).unwrap();
    gl.enable_vertex_attrib_array(0, true).unwrap();

    gl.clear_color(0.0, 0.0, 1.0, 1.0);
    gl.clear().unwrap();
    gl.set_uniform_4f("u_color", [1.0, 0.0, 0.0, 1.0]).unwrap();
    gl.draw_arrays(DrawMode::Triangles, 0, 3).unwrap();

    let mut fb = vec![0u8; 16 * 16 * 4];
    gl.read_pixels_rgba8(&mut mem, 0x3_0000, 16, 16).unwrap();
    mem.read(0x3_0000, &mut fb).unwrap();
    assert_eq!(pixel_at(&fb, 16, 1, 1), [255, 0, 0, 255]); // inside triangle
    assert_eq!(pixel_at(&fb, 16, 14, 14), [0, 0, 255, 255]); // outside triangle

    // Indexed quad via u16 ElementArrayBuffer with per-vertex color attribute (loc 2).
    // Interleaved layout: pos(vec2) + color(vec4) = 24 bytes stride.
    let quad_verts = f32s_to_bytes(&[
        -1.0, -1.0, 1.0, 0.0, 0.0, 1.0, // v0: bottom-left red
        1.0, -1.0, 0.0, 1.0, 0.0, 1.0, // v1: bottom-right green
        1.0, 1.0, 0.0, 0.0, 1.0, 1.0, // v2: top-right blue
        -1.0, 1.0, 1.0, 1.0, 0.0, 1.0, // v3: top-left yellow
    ]);
    let idx_u16 = u16s_to_bytes(&[0, 1, 2, 0, 2, 3]);
    let idx_u8: [u8; 6] = [0, 1, 2, 0, 2, 3];
    let idx_u32 = u32s_to_bytes(&[0, 1, 2, 0, 2, 3]);
    mem.map(0x2_1000, quad_verts.len(), Perms::READ, &quad_verts)
        .unwrap();
    mem.map(0x2_2000, idx_u16.len(), Perms::READ, &idx_u16)
        .unwrap();
    mem.map(0x2_3000, idx_u8.len(), Perms::READ, &idx_u8)
        .unwrap();
    mem.map(0x2_4000, idx_u32.len(), Perms::READ, &idx_u32)
        .unwrap();

    let qvbo = gl
        .upload_buffer(&mem, 0x2_1000, quad_verts.len(), 24)
        .unwrap();
    gl.bind_buffer(qvbo).unwrap();
    gl.vertex_attrib_pointer(0, 2, 24, 0).unwrap();
    gl.vertex_attrib_pointer(2, 4, 24, 8).unwrap();
    gl.enable_vertex_attrib_array(2, true).unwrap();
    gl.set_uniform_4f("u_color", [1.0, 1.0, 1.0, 1.0]).unwrap();

    for (addr, len, itype) in [
        (0x2_2000, idx_u16.len(), IndexType::UnsignedShort),
        (0x2_3000, idx_u8.len(), IndexType::UnsignedByte),
        (0x2_4000, idx_u32.len(), IndexType::UnsignedInt),
    ] {
        let ibo = gl.upload_index_buffer(&mem, addr, len, itype).unwrap();
        gl.bind_buffer_target(BufferTarget::ElementArrayBuffer, Some(ibo))
            .unwrap();
        gl.clear().unwrap();
        gl.draw_elements(DrawMode::Triangles, 6, itype, 0).unwrap();
        gl.read_pixels_rgba8(&mut mem, 0x3_0000, 16, 16).unwrap();
        mem.read(0x3_0000, &mut fb).unwrap();
        let bl = pixel_at(&fb, 16, 0, 0);
        let br = pixel_at(&fb, 16, 15, 0);
        let tr = pixel_at(&fb, 16, 15, 15);
        let tl = pixel_at(&fb, 16, 0, 15);
        assert!(bl[0] > 220 && bl[1] < 30 && bl[2] < 30, "bl={bl:?}");
        assert!(br[1] > 220 && br[0] < 30 && br[2] < 30, "br={br:?}");
        assert!(tr[2] > 220 && tr[0] < 30 && tr[1] < 30, "tr={tr:?}");
        assert!(tl[0] > 220 && tl[1] > 220 && tl[2] < 30, "tl={tl:?}");
    }

    // TriangleStrip, TriangleFan, Lines, LineStrip, Points exercise all DrawMode variants.
    gl.enable_vertex_attrib_array(2, false).unwrap();
    gl.set_uniform_4f("u_color", [0.0, 1.0, 0.0, 1.0]).unwrap();
    gl.clear_color(0.0, 0.0, 0.0, 1.0);
    gl.clear().unwrap();
    gl.draw_arrays(DrawMode::Points, 0, 4).unwrap();
    gl.draw_arrays(DrawMode::Lines, 0, 4).unwrap();
    gl.draw_arrays(DrawMode::LineStrip, 0, 4).unwrap();
    gl.draw_arrays(DrawMode::TriangleFan, 0, 4).unwrap();
    gl.draw_arrays(DrawMode::TriangleStrip, 0, 3).unwrap();

    let stats = gl.draw_stats();
    assert_eq!(stats.draw_calls, 9);
    assert!(stats.fragments_written > 0);
    assert!(stats.primitives_rasterized >= 9);
}

#[test]
fn software_mvp_scissor_blend_depth_and_color_mask() {
    let mut mem = GuestMemory::new();
    let mut gl = GuestGlesContext::new();
    gl.create_surface(8, 8).unwrap();
    setup_basic_program(&mut gl, &mut mem);

    // Full-screen quad with Z = 0.0 (mapped to depth 0.5).
    let near_quad = f32s_to_bytes(&[
        -1.0, -1.0, -0.6, // ndc z=-0.6 -> depth 0.2
        1.0, -1.0, -0.6, 1.0, 1.0, -0.6, -1.0, 1.0, -0.6,
    ]);
    let far_quad = f32s_to_bytes(&[
        -1.0, -1.0, 0.6, // ndc z=+0.6 -> depth 0.8
        1.0, -1.0, 0.6, 1.0, 1.0, 0.6, -1.0, 1.0, 0.6,
    ]);
    let idx = u16s_to_bytes(&[0, 1, 2, 0, 2, 3]);
    mem.map(0x2_0000, near_quad.len(), Perms::READ, &near_quad)
        .unwrap();
    mem.map(0x2_1000, far_quad.len(), Perms::READ, &far_quad)
        .unwrap();
    mem.map(0x2_2000, idx.len(), Perms::READ, &idx).unwrap();
    mem.map(0x3_0000, 8 * 8 * 4, Perms::READ_WRITE, &[])
        .unwrap();

    let ibo = gl
        .upload_index_buffer(&mem, 0x2_2000, idx.len(), IndexType::UnsignedShort)
        .unwrap();
    gl.bind_buffer_target(BufferTarget::ElementArrayBuffer, Some(ibo))
        .unwrap();

    // 1. Depth test: draw closer blue quad, then farther green quad -> blue must win.
    let vbo_near = gl
        .upload_buffer(&mem, 0x2_0000, near_quad.len(), 12)
        .unwrap();
    let vbo_far = gl
        .upload_buffer(&mem, 0x2_1000, far_quad.len(), 12)
        .unwrap();
    gl.clear_color(0.0, 0.0, 0.0, 1.0);
    gl.clear_depth(1.0);
    gl.clear_mask(true, true).unwrap();
    gl.set_depth_test(true);
    gl.set_depth_func(DepthFunc::Less);
    gl.set_depth_mask(true);

    gl.bind_buffer(vbo_near).unwrap();
    gl.vertex_attrib_pointer(0, 3, 12, 0).unwrap();
    gl.enable_vertex_attrib_array(0, true).unwrap();
    gl.set_uniform_4f("u_color", [0.0, 0.0, 1.0, 1.0]).unwrap();
    gl.draw_elements(DrawMode::Triangles, 6, IndexType::UnsignedShort, 0)
        .unwrap();

    gl.bind_buffer(vbo_far).unwrap();
    gl.vertex_attrib_pointer(0, 3, 12, 0).unwrap();
    gl.set_uniform_4f("u_color", [0.0, 1.0, 0.0, 1.0]).unwrap();
    gl.draw_elements(DrawMode::Triangles, 6, IndexType::UnsignedShort, 0)
        .unwrap();

    let mut fb = vec![0u8; 8 * 8 * 4];
    gl.read_pixels_rgba8(&mut mem, 0x3_0000, 8, 8).unwrap();
    mem.read(0x3_0000, &mut fb).unwrap();
    assert_eq!(pixel_at(&fb, 8, 4, 4), [0, 0, 255, 255]);
    assert!(gl.draw_stats().fragments_depth_rejected >= 64);

    let depths = gl.read_depth_f32(8, 8).unwrap();
    assert!((depths[4 * 8 + 4] - 0.2).abs() < 1e-4);

    // 2. Scissor + Alpha Blend over blue background: semi-transparent red in [2..6, 2..6].
    gl.set_depth_test(false);
    gl.scissor(2, 2, 4, 4).unwrap();
    gl.set_scissor_test(true);
    gl.set_blend_enabled(true);
    gl.set_blend_func(BlendFactor::SrcAlpha, BlendFactor::OneMinusSrcAlpha);
    gl.set_uniform_4f("u_color", [1.0, 0.0, 0.0, 0.5]).unwrap();
    gl.draw_elements(DrawMode::Triangles, 6, IndexType::UnsignedShort, 0)
        .unwrap();
    gl.read_pixels_rgba8(&mut mem, 0x3_0000, 8, 8).unwrap();
    mem.read(0x3_0000, &mut fb).unwrap();
    assert_eq!(pixel_at(&fb, 8, 0, 0), [0, 0, 255, 255]); // scissor-clipped
    let blended = pixel_at(&fb, 8, 4, 4);
    assert_eq!(blended, [128, 0, 128, 191]); // 0.5*1 + 0.5*0=0.5, 0.5*0.5 + 0.5*1=0.75
    assert!(gl.draw_stats().fragments_scissor_clipped > 0);

    // 3. MVP matrix translation shifts quad right by +1.0 NDC (covers right half only).
    gl.set_scissor_test(false);
    gl.set_blend_enabled(false);
    gl.clear_color(0.0, 0.0, 0.0, 1.0);
    gl.clear().unwrap();
    #[rustfmt::skip]
    let translate_right: [f32; 16] = [
        1.0, 0.0, 0.0, 0.0,
        0.0, 1.0, 0.0, 0.0,
        0.0, 0.0, 1.0, 0.0,
        1.0, 0.0, 0.0, 1.0,
    ];
    gl.set_uniform_mat4fv("u_mvp", translate_right).unwrap();
    gl.set_uniform_4f("u_color", [1.0, 1.0, 0.0, 1.0]).unwrap();
    gl.draw_elements(DrawMode::Triangles, 6, IndexType::UnsignedShort, 0)
        .unwrap();
    gl.read_pixels_rgba8(&mut mem, 0x3_0000, 8, 8).unwrap();
    mem.read(0x3_0000, &mut fb).unwrap();
    assert_eq!(pixel_at(&fb, 8, 1, 4), [0, 0, 0, 255]); // left half empty
    assert_eq!(pixel_at(&fb, 8, 6, 4), [255, 255, 0, 255]); // right half filled

    // 4. Color mask (G only)
    gl.set_uniform_mat4fv(
        "u_mvp",
        [
            1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0,
        ],
    )
    .unwrap();
    gl.set_color_mask(false, true, false, false);
    gl.set_uniform_4f("u_color", [1.0, 0.25, 1.0, 0.0]).unwrap();
    gl.draw_elements(DrawMode::Triangles, 6, IndexType::UnsignedShort, 0)
        .unwrap();
    gl.read_pixels_rgba8(&mut mem, 0x3_0000, 8, 8).unwrap();
    mem.read(0x3_0000, &mut fb).unwrap();
    assert_eq!(pixel_at(&fb, 8, 6, 4), [255, 64, 0, 255]);
}

#[test]
fn software_texture_sub_image_linear_filter_and_wrap_modes() {
    let mut mem = GuestMemory::new();
    let mut gl = GuestGlesContext::new();
    gl.create_surface(8, 8).unwrap();
    setup_basic_program(&mut gl, &mut mem);

    // 2x1 RGBA8 texture: left red, right blue.
    let tex_data = [255u8, 0, 0, 255, 0, 0, 255, 255];
    let patch_green = [0u8, 255, 0, 255];
    // Full-screen quad with UV in [0..2] to test Repeat vs ClampToEdge.
    let quad = f32s_to_bytes(&[
        -1.0, -1.0, 0.0, 0.0, 1.0, -1.0, 1.0, 0.0, 1.0, 1.0, 1.0, 1.0, -1.0, 1.0, 0.0, 1.0,
    ]);
    let idx = u16s_to_bytes(&[0, 1, 2, 0, 2, 3]);
    mem.map(0x2_0000, tex_data.len(), Perms::READ, &tex_data)
        .unwrap();
    mem.map(0x2_1000, patch_green.len(), Perms::READ, &patch_green)
        .unwrap();
    mem.map(0x2_2000, quad.len(), Perms::READ, &quad).unwrap();
    mem.map(0x2_3000, idx.len(), Perms::READ, &idx).unwrap();
    mem.map(0x3_0000, 8 * 8 * 4, Perms::READ_WRITE, &[])
        .unwrap();

    let tex = gl.upload_texture_rgba8(&mem, 0x2_0000, 2, 1).unwrap();
    gl.set_active_texture(0).unwrap();
    assert_eq!(
        gl.set_active_texture(8),
        Err(GlesError::InvalidTextureUnit(8))
    );
    gl.bind_texture(Some(tex)).unwrap();
    gl.set_texture_params(
        tex,
        TextureParams {
            min_filter: TextureFilter::Linear,
            mag_filter: TextureFilter::Linear,
            wrap_s: TextureWrap::ClampToEdge,
            wrap_t: TextureWrap::ClampToEdge,
        },
    )
    .unwrap();

    let vbo = gl.upload_buffer(&mem, 0x2_2000, quad.len(), 16).unwrap();
    let ibo = gl
        .upload_index_buffer(&mem, 0x2_3000, idx.len(), IndexType::UnsignedShort)
        .unwrap();
    gl.bind_buffer(vbo).unwrap();
    gl.vertex_attrib_pointer(0, 2, 16, 0).unwrap();
    gl.vertex_attrib_pointer(1, 2, 16, 8).unwrap();
    gl.enable_vertex_attrib_array(0, true).unwrap();
    gl.enable_vertex_attrib_array(1, true).unwrap();
    gl.bind_buffer_target(BufferTarget::ElementArrayBuffer, Some(ibo))
        .unwrap();
    gl.set_uniform_4f("u_color", [1.0, 1.0, 1.0, 1.0]).unwrap();
    gl.draw_elements(DrawMode::Triangles, 6, IndexType::UnsignedShort, 0)
        .unwrap();

    let mut fb = vec![0u8; 8 * 8 * 4];
    gl.read_pixels_rgba8(&mut mem, 0x3_0000, 8, 8).unwrap();
    mem.read(0x3_0000, &mut fb).unwrap();
    // Middle pixel (x=3 -> u = 3.5/8 = 0.4375) must be linearly blended purple (both R and B > 80).
    let mid = pixel_at(&fb, 8, 3, 4);
    assert!(
        mid[0] > 80 && mid[2] > 80,
        "expected linear blend, got {mid:?}"
    );

    // Patch texel (1,0) from blue to green via tex_sub_image_2d_rgba8.
    gl.tex_sub_image_2d_rgba8(&mem, tex, 1, 0, 1, 1, 0x2_1000)
        .unwrap();
    gl.set_texture_params(
        tex,
        TextureParams {
            min_filter: TextureFilter::Nearest,
            mag_filter: TextureFilter::Nearest,
            wrap_s: TextureWrap::Repeat,
            wrap_t: TextureWrap::Repeat,
        },
    )
    .unwrap();
    gl.draw_elements(DrawMode::Triangles, 6, IndexType::UnsignedShort, 0)
        .unwrap();
    gl.read_pixels_rgba8(&mut mem, 0x3_0000, 8, 8).unwrap();
    mem.read(0x3_0000, &mut fb).unwrap();
    assert_eq!(pixel_at(&fb, 8, 0, 0), [255, 0, 0, 255]);
    assert_eq!(pixel_at(&fb, 8, 7, 0), [0, 255, 0, 255]);
}

#[test]
fn anative_window_lifecycle_resize_pause_resume_and_swap_buffers() {
    let mut win = ANativeWindow::new(4, 4, SurfaceFormat::Rgba8888).unwrap();
    assert_eq!(win.state(), SurfaceState::Created);
    assert_eq!(win.ref_count(), 1);

    let mut gl = GuestGlesContext::new();
    gl.attach_native_window(&win).unwrap();
    gl.clear_color(1.0, 0.5, 0.0, 0.25);
    gl.clear().unwrap();
    assert_eq!(gl.swap_buffers(&mut win).unwrap(), 1);
    assert_eq!(win.present_count(), 1);
    assert_eq!(win.state(), SurfaceState::Active);
    let frame = win.last_frame().unwrap();
    assert_eq!(&frame[0..4], &[255, 128, 0, 64]);

    // Resize bumps generation; swapping before sync must fail closed.
    win.resize(6, 5).unwrap();
    assert_eq!(win.resize_count(), 1);
    assert!(win.last_frame().is_none());
    assert!(matches!(
        gl.swap_buffers(&mut win),
        Err(GlesError::WindowSizeMismatch {
            window: (6, 5),
            surface: (4, 4)
        })
    ));
    assert!(gl.sync_native_window(&win).unwrap());
    assert!(!gl.sync_native_window(&win).unwrap());
    assert_eq!(gl.surface_dimensions(), Some((6, 5)));

    // RGBX8888 forces alpha=255; RGB565 packs 2 bytes per pixel.
    win.set_buffers_geometry(6, 5, SurfaceFormat::Rgbx8888)
        .unwrap();
    gl.sync_native_window(&win).unwrap();
    gl.clear_color(0.0, 1.0, 0.0, 0.1);
    gl.clear().unwrap();
    gl.swap_buffers(&mut win).unwrap();
    assert_eq!(&win.last_frame().unwrap()[0..4], &[0, 255, 0, 255]);

    win.set_buffers_geometry(2, 2, SurfaceFormat::Rgb565)
        .unwrap();
    gl.sync_native_window(&win).unwrap();
    gl.clear_color(1.0, 0.0, 0.0, 1.0);
    gl.clear().unwrap();
    gl.swap_buffers(&mut win).unwrap();
    let f565 = win.last_frame().unwrap();
    assert_eq!(f565.len(), 8);
    assert_eq!(u16::from_le_bytes([f565[0], f565[1]]), 0xF800);

    // Pause / resume lifecycle.
    assert_eq!(win.unlock_and_post(), Err(GlesError::WindowNotLocked));
    let _ = win.lock().unwrap();
    assert!(matches!(win.resize(4, 4), Err(GlesError::WindowLocked)));
    assert_eq!(win.pause(), Err(GlesError::WindowLocked));
    win.unlock_and_post().unwrap();

    win.pause().unwrap();
    assert_eq!(win.state(), SurfaceState::Paused);
    assert!(matches!(
        gl.sync_native_window(&win),
        Err(GlesError::InvalidWindowState("paused"))
    ));
    win.resume().unwrap();
    assert_eq!(win.state(), SurfaceState::Active);
    assert!(gl.sync_native_window(&win).unwrap());

    // Refcount release -> Destroyed.
    assert_eq!(win.acquire().unwrap(), 2);
    assert_eq!(win.release().unwrap(), 1);
    assert_eq!(win.release().unwrap(), 0);
    assert_eq!(win.state(), SurfaceState::Destroyed);
    assert!(matches!(
        win.resize(4, 4),
        Err(GlesError::InvalidWindowState("destroyed"))
    ));
}

#[test]
fn bounded_input_event_queue_touch_key_resize_and_negative_controls() {
    assert!(InputEventQueue::new(0).is_err());
    assert!(InputEventQueue::new(257).is_err());

    let mut q = InputEventQueue::new(3).unwrap();
    assert!(q.is_empty());
    assert_eq!(q.capacity(), 3);

    assert_eq!(
        q.push(InputEvent::Touch {
            action: TouchAction::Down,
            pointer_id: 0,
            x: f32::NAN,
            y: 1.0,
            timestamp_ns: 1,
        }),
        Err(GlesError::InvalidInputEvent("non-finite touch coordinate"))
    );

    q.push(InputEvent::Touch {
        action: TouchAction::Down,
        pointer_id: 0,
        x: 10.0,
        y: 20.0,
        timestamp_ns: 100,
    })
    .unwrap();
    q.push(InputEvent::Key {
        action: KeyAction::Down,
        key_code: 29,
        unicode_char: b'a' as u32,
        repeat: false,
        timestamp_ns: 200,
    })
    .unwrap();
    q.push(InputEvent::Resize {
        width: 32,
        height: 24,
        timestamp_ns: 300,
    })
    .unwrap();
    assert_eq!(q.len(), 3);
    assert_eq!(
        q.push(InputEvent::Key {
            action: KeyAction::Up,
            key_code: 29,
            unicode_char: b'a' as u32,
            repeat: false,
            timestamp_ns: 400,
        }),
        Err(GlesError::InputQueueFull)
    );
    assert_eq!(q.dropped_count(), 1);

    let mut win = ANativeWindow::new(8, 8, SurfaceFormat::Rgba8888).unwrap();
    assert!(matches!(
        q.dispatch_next_to_window(&mut win).unwrap(),
        Some(InputEvent::Touch {
            action: TouchAction::Down,
            ..
        })
    ));
    assert_eq!(win.width(), 8);
    assert!(matches!(
        q.dispatch_next_to_window(&mut win).unwrap(),
        Some(InputEvent::Key {
            action: KeyAction::Down,
            ..
        })
    ));
    assert!(matches!(
        q.dispatch_next_to_window(&mut win).unwrap(),
        Some(InputEvent::Resize {
            width: 32,
            height: 24,
            ..
        })
    ));
    assert_eq!((win.width(), win.height()), (32, 24));
    assert_eq!(q.processed_count(), 3);
    assert!(q.is_empty());
}

#[test]
fn shader_and_buffer_negative_controls_and_object_lifecycle() {
    let mut mem = GuestMemory::new();
    let bad_brace = b"#version 300 es\nvoid main() { gl_Position = vec4(0.0);";
    let bad_comment = b"#version 300 es\n/* unterminated\nvoid main() {}";
    let ok_vs = b"#version 300 es\nvoid main() { gl_Position = vec4(0.0); }";
    let ok_fs =
        b"#version 300 es\nprecision mediump float;\nout vec4 o;\nvoid main(){ o=vec4(1.0); }";
    let verts = f32s_to_bytes(&[0.0, 0.0, 1.0, 0.0, 0.0, 1.0]);
    let bad_idx = u16s_to_bytes(&[0, 1, 9]);

    mem.map(0x1_0000, bad_brace.len(), Perms::READ, bad_brace)
        .unwrap();
    mem.map(0x1_1000, bad_comment.len(), Perms::READ, bad_comment)
        .unwrap();
    mem.map(0x1_2000, ok_vs.len(), Perms::READ, ok_vs).unwrap();
    mem.map(0x1_3000, ok_fs.len(), Perms::READ, ok_fs).unwrap();
    mem.map(0x2_0000, verts.len(), Perms::READ, &verts).unwrap();
    mem.map(0x2_1000, bad_idx.len(), Perms::READ, &bad_idx)
        .unwrap();

    let mut gl = GuestGlesContext::new();
    gl.create_surface(4, 4).unwrap();
    assert!(matches!(
        gl.compile_shader(&mem, ShaderKind::Vertex, 0x1_0000, bad_brace.len()),
        Err(GlesError::ShaderCompileFailed(_))
    ));
    assert!(matches!(
        gl.compile_shader(&mem, ShaderKind::Fragment, 0x1_1000, bad_comment.len()),
        Err(GlesError::ShaderCompileFailed(_))
    ));
    let vs = gl
        .compile_shader(&mem, ShaderKind::Vertex, 0x1_2000, ok_vs.len())
        .unwrap();
    let fs = gl
        .compile_shader(&mem, ShaderKind::Fragment, 0x1_3000, ok_fs.len())
        .unwrap();
    assert_eq!(
        gl.create_program(fs, vs),
        Err(GlesError::ProgramLinkFailed("first shader is not vertex"))
    );
    let prog = gl.create_program(vs, fs).unwrap();
    gl.use_program(prog).unwrap();
    assert_eq!(
        gl.set_uniform_1f("u_bad", f32::INFINITY),
        Err(GlesError::InvalidUniform("non-finite uniform component"))
    );

    let vbo = gl.upload_buffer(&mem, 0x2_0000, verts.len(), 8).unwrap();
    gl.bind_buffer(vbo).unwrap();
    assert_eq!(
        gl.draw_elements(DrawMode::Triangles, 3, IndexType::UnsignedShort, 0),
        Err(GlesError::NoVertexAttribEnabled)
    );
    gl.vertex_attrib_pointer(0, 2, 8, 0).unwrap();
    gl.enable_vertex_attrib_array(0, true).unwrap();
    assert_eq!(
        gl.draw_elements(DrawMode::Triangles, 3, IndexType::UnsignedShort, 0),
        Err(GlesError::InvalidIndexBuffer)
    );
    let ibo = gl
        .upload_index_buffer(&mem, 0x2_1000, bad_idx.len(), IndexType::UnsignedShort)
        .unwrap();
    gl.bind_buffer_target(BufferTarget::ElementArrayBuffer, Some(ibo))
        .unwrap();
    assert_eq!(
        gl.draw_elements(DrawMode::Triangles, 3, IndexType::UnsignedShort, 1),
        Err(GlesError::InvalidIndexRange {
            offset: 1,
            count: 3,
            byte_len: 6
        })
    );
    assert_eq!(
        gl.draw_elements(DrawMode::Triangles, 3, IndexType::UnsignedShort, 0),
        Err(GlesError::IndexOutOfBounds {
            index: 9,
            vertex_count: 3
        })
    );

    // Delete lifecycle + double-delete fail closed.
    gl.delete_buffer(ibo).unwrap();
    assert_eq!(gl.delete_buffer(ibo), Err(GlesError::InvalidBuffer(ibo)));
    gl.delete_buffer(vbo).unwrap();
    gl.delete_program(prog).unwrap();
    assert_eq!(
        gl.delete_program(prog),
        Err(GlesError::InvalidProgram(prog))
    );
    gl.delete_shader(vs).unwrap();
    gl.delete_shader(fs).unwrap();
}

#[test]
fn angle_missing_dir_fails_gracefully() {
    let missing = Path::new(r"C:\__a64_runtime_nonexistent_angle_dir__");
    assert!(matches!(
        probe_angle_from_dir(missing),
        Err(GlesError::AngleUnavailable(_))
    ));
    assert!(matches!(
        AngleBackend::load_from_dir(missing),
        Err(GlesError::AngleUnavailable(_))
    ));
}

#[test]
fn angle_d3d11_hardware_shader_draw_and_readback() {
    let _angle_guard = lock_angle_test();
    let probe = match probe_angle() {
        Ok(info) => info,
        Err(e) => {
            eprintln!("ANGLE unavailable on this host (graceful fallback verified): {e}");
            let mut sw = GuestGlesContext::new();
            assert_eq!(sw.backend_kind(), RenderBackendKind::Software);
            sw.create_surface(2, 2).unwrap();
            return;
        }
    };
    eprintln!(
        "ANGLE host detected: dir={} egl={:?} gles={:?} renderer={} glsl={}",
        probe.dll_dir, probe.egl_version, probe.gles_version, probe.gl_renderer, probe.glsl_version
    );
    assert!(probe.gles_version.0 >= 3);

    let mut mem = GuestMemory::new();
    let vs = b"#version 300 es\nlayout(location=0) in vec3 a_pos;\nlayout(location=1) in vec2 a_uv;\nout vec2 v_uv;\nvoid main() { gl_Position = vec4(a_pos, 1.0); v_uv = a_uv; }\n";
    let fs_solid = b"#version 300 es\nprecision mediump float;\nuniform vec4 u_color;\nout vec4 o_col;\nvoid main() { o_col = u_color; }\n";
    let fs_tex = b"#version 300 es\nprecision mediump float;\nuniform vec4 u_color;\nuniform sampler2D u_tex;\nin vec2 v_uv;\nout vec4 o_col;\nvoid main() { o_col = texture(u_tex, v_uv) * u_color; }\n";
    let fs_broken = b"#version 300 es\nprecision mediump float;\nout vec4 o_col;\nvoid main() { o_col = nonexistent_symbol; }\n";

    // Triangle covering bottom-left half of 16x16 surface (z = 0.0 -> depth 0.5).
    let tri = f32s_to_bytes(&[
        -1.0, -1.0, 0.0, 0.0, 0.0, // v0
        1.0, -1.0, 0.0, 1.0, 0.0, // v1
        -1.0, 1.0, 0.0, 0.0, 1.0, // v2
    ]);
    // Fullscreen quad with near depth (ndc z = -0.5 -> depth 0.25) and far depth (ndc z = +0.5).
    let quad_near = f32s_to_bytes(&[
        -1.0, -1.0, -0.5, 0.0, 0.0, 1.0, -1.0, -0.5, 1.0, 0.0, 1.0, 1.0, -0.5, 1.0, 1.0, -1.0, 1.0,
        -0.5, 0.0, 1.0,
    ]);
    let quad_far = f32s_to_bytes(&[
        -1.0, -1.0, 0.5, 0.0, 0.0, 1.0, -1.0, 0.5, 1.0, 0.0, 1.0, 1.0, 0.5, 1.0, 1.0, -1.0, 1.0,
        0.5, 0.0, 1.0,
    ]);
    let quad_idx = u16s_to_bytes(&[0, 1, 2, 0, 2, 3]);
    let tex_2x2 = [
        200u8, 100, 50, 255, // (0,0)
        100, 200, 50, 255, // (1,0)
        50, 100, 200, 255, // (0,1)
        255, 255, 255, 255, // (1,1)
    ];

    mem.map(0x1_0000, vs.len(), Perms::READ, vs).unwrap();
    mem.map(0x1_1000, fs_solid.len(), Perms::READ, fs_solid)
        .unwrap();
    mem.map(0x1_2000, fs_tex.len(), Perms::READ, fs_tex)
        .unwrap();
    mem.map(0x1_3000, fs_broken.len(), Perms::READ, fs_broken)
        .unwrap();
    mem.map(0x2_0000, tri.len(), Perms::READ, &tri).unwrap();
    mem.map(0x2_1000, quad_near.len(), Perms::READ, &quad_near)
        .unwrap();
    mem.map(0x2_2000, quad_far.len(), Perms::READ, &quad_far)
        .unwrap();
    mem.map(0x2_3000, quad_idx.len(), Perms::READ, &quad_idx)
        .unwrap();
    mem.map(0x2_4000, tex_2x2.len(), Perms::READ, &tex_2x2)
        .unwrap();
    mem.map(0x3_0000, 16 * 16 * 4, Perms::READ_WRITE, &[])
        .unwrap();

    let mut gl = GuestGlesContext::new();
    let renderer = gl
        .try_enable_angle()
        .expect("enable ANGLE D3D11")
        .gl_renderer
        .clone();
    assert_eq!(gl.backend_kind(), RenderBackendKind::AngleD3D11);
    assert!(renderer.contains("ANGLE"));
    // Second concurrent live AngleBackend instance must fail closed instead of racing ANGLE 2.1.0.
    assert!(matches!(
        AngleBackend::load_default(),
        Err(GlesError::AngleUnavailable(_))
    ));
    gl.create_surface(16, 16).unwrap();

    // Real ANGLE GLSL compiler error propagation.
    assert!(matches!(
        gl.compile_shader(&mem, ShaderKind::Fragment, 0x1_3000, fs_broken.len()),
        Err(GlesError::ShaderCompileFailed(msg)) if !msg.is_empty()
    ));

    let vs_id = gl
        .compile_shader(&mem, ShaderKind::Vertex, 0x1_0000, vs.len())
        .unwrap();
    let fs_solid_id = gl
        .compile_shader(&mem, ShaderKind::Fragment, 0x1_1000, fs_solid.len())
        .unwrap();
    let fs_tex_id = gl
        .compile_shader(&mem, ShaderKind::Fragment, 0x1_2000, fs_tex.len())
        .unwrap();
    let prog_solid = gl.create_program(vs_id, fs_solid_id).unwrap();
    let prog_tex = gl.create_program(vs_id, fs_tex_id).unwrap();

    // 1. Sentinel magenta clear readback directly from GPU.
    gl.clear_color(1.0, 0.0, 1.0, 1.0);
    gl.clear_mask(true, true).unwrap();
    let mut gpu_fb = vec![0u8; 16 * 16 * 4];
    gl.read_pixels_rgba8(&mut mem, 0x3_0000, 16, 16).unwrap();
    mem.read(0x3_0000, &mut gpu_fb).unwrap();
    assert_eq!(pixel_at(&gpu_fb, 16, 0, 0), [255, 0, 255, 255]);
    assert_eq!(pixel_at(&gpu_fb, 16, 15, 15), [255, 0, 255, 255]);

    // 2. Real GPU triangle draw from guest VBO.
    let vbo_tri = gl.upload_buffer(&mem, 0x2_0000, tri.len(), 20).unwrap();
    gl.use_program(prog_solid).unwrap();
    gl.bind_buffer(vbo_tri).unwrap();
    gl.vertex_attrib_pointer(0, 3, 20, 0).unwrap();
    gl.vertex_attrib_pointer(1, 2, 20, 12).unwrap();
    gl.enable_vertex_attrib_array(0, true).unwrap();
    gl.enable_vertex_attrib_array(1, true).unwrap();
    gl.set_uniform_4f("u_color", [1.0, 0.0, 0.0, 1.0]).unwrap();
    gl.draw_arrays(DrawMode::Triangles, 0, 3).unwrap();

    gl.read_pixels_rgba8(&mut mem, 0x3_0000, 16, 16).unwrap();
    mem.read(0x3_0000, &mut gpu_fb).unwrap();
    assert_eq!(pixel_at(&gpu_fb, 16, 1, 1), [255, 0, 0, 255]);
    assert_eq!(pixel_at(&gpu_fb, 16, 14, 14), [255, 0, 255, 255]);

    // Verify exact software vs ANGLE D3D11 agreement on corner pixels for same triangle.
    let mut sw = GuestGlesContext::new();
    sw.create_surface(16, 16).unwrap();
    let sw_vs = sw
        .compile_shader(&mem, ShaderKind::Vertex, 0x1_0000, vs.len())
        .unwrap();
    let sw_fs = sw
        .compile_shader(&mem, ShaderKind::Fragment, 0x1_1000, fs_solid.len())
        .unwrap();
    let sw_prog = sw.create_program(sw_vs, sw_fs).unwrap();
    sw.use_program(sw_prog).unwrap();
    let sw_vbo = sw.upload_buffer(&mem, 0x2_0000, tri.len(), 20).unwrap();
    sw.bind_buffer(sw_vbo).unwrap();
    sw.vertex_attrib_pointer(0, 3, 20, 0).unwrap();
    sw.enable_vertex_attrib_array(0, true).unwrap();
    sw.clear_color(1.0, 0.0, 1.0, 1.0);
    sw.clear().unwrap();
    sw.set_uniform_4f("u_color", [1.0, 0.0, 0.0, 1.0]).unwrap();
    sw.draw_arrays(DrawMode::Triangles, 0, 3).unwrap();
    let mut sw_fb = vec![0u8; 16 * 16 * 4];
    sw.read_pixels_rgba8(&mut mem, 0x3_0000, 16, 16).unwrap();
    mem.read(0x3_0000, &mut sw_fb).unwrap();
    assert_eq!(pixel_at(&sw_fb, 16, 1, 1), pixel_at(&gpu_fb, 16, 1, 1));
    assert_eq!(pixel_at(&sw_fb, 16, 14, 14), pixel_at(&gpu_fb, 16, 14, 14));

    // 3. Real GPU indexed quad + RGBA8 texture modulation.
    let vbo_near = gl
        .upload_buffer(&mem, 0x2_1000, quad_near.len(), 20)
        .unwrap();
    let vbo_far = gl
        .upload_buffer(&mem, 0x2_2000, quad_far.len(), 20)
        .unwrap();
    let ibo = gl
        .upload_index_buffer(&mem, 0x2_3000, quad_idx.len(), IndexType::UnsignedShort)
        .unwrap();
    let tex = gl.upload_texture_rgba8(&mem, 0x2_4000, 2, 2).unwrap();
    gl.use_program(prog_tex).unwrap();
    gl.set_active_texture(0).unwrap();
    gl.bind_texture(Some(tex)).unwrap();
    gl.set_uniform_1i("u_tex", 0).unwrap();
    gl.set_uniform_4f("u_color", [0.5, 1.0, 1.0, 1.0]).unwrap();
    gl.bind_buffer(vbo_near).unwrap();
    gl.vertex_attrib_pointer(0, 3, 20, 0).unwrap();
    gl.vertex_attrib_pointer(1, 2, 20, 12).unwrap();
    gl.bind_buffer_target(BufferTarget::ElementArrayBuffer, Some(ibo))
        .unwrap();
    gl.draw_elements(DrawMode::Triangles, 6, IndexType::UnsignedShort, 0)
        .unwrap();
    gl.read_pixels_rgba8(&mut mem, 0x3_0000, 16, 16).unwrap();
    mem.read(0x3_0000, &mut gpu_fb).unwrap();
    let c00 = pixel_at(&gpu_fb, 16, 2, 2);
    let c10 = pixel_at(&gpu_fb, 16, 13, 2);
    let c01 = pixel_at(&gpu_fb, 16, 2, 13);
    let c11 = pixel_at(&gpu_fb, 16, 13, 13);
    assert!(
        (i32::from(c00[0]) - 100).abs() <= 1 && c00[1] == 100 && c00[2] == 50,
        "c00={c00:?}"
    );
    assert!(
        (i32::from(c10[0]) - 50).abs() <= 1 && c10[1] == 200 && c10[2] == 50,
        "c10={c10:?}"
    );
    assert!(
        (i32::from(c01[0]) - 25).abs() <= 1 && c01[1] == 100 && c01[2] == 200,
        "c01={c01:?}"
    );
    assert!(
        (i32::from(c11[0]) - 128).abs() <= 1 && c11[1] == 255 && c11[2] == 255,
        "c11={c11:?}"
    );

    // 4. Real GPU depth test + surface resize (16x16 -> 8x8).
    gl.create_surface(8, 8).unwrap();
    gl.use_program(prog_solid).unwrap();
    gl.set_depth_test(true);
    gl.set_depth_func(DepthFunc::Less);
    gl.clear_color(0.0, 0.0, 0.0, 1.0);
    gl.clear_depth(1.0);
    gl.clear_mask(true, true).unwrap();
    gl.bind_buffer(vbo_near).unwrap();
    gl.vertex_attrib_pointer(0, 3, 20, 0).unwrap();
    gl.vertex_attrib_pointer(1, 2, 20, 12).unwrap();
    gl.set_uniform_4f("u_color", [0.0, 1.0, 0.0, 1.0]).unwrap();
    gl.draw_elements(DrawMode::Triangles, 6, IndexType::UnsignedShort, 0)
        .unwrap();
    gl.bind_buffer(vbo_far).unwrap();
    gl.vertex_attrib_pointer(0, 3, 20, 0).unwrap();
    gl.vertex_attrib_pointer(1, 2, 20, 12).unwrap();
    gl.set_uniform_4f("u_color", [0.0, 0.0, 1.0, 1.0]).unwrap();
    gl.draw_elements(DrawMode::Triangles, 6, IndexType::UnsignedShort, 0)
        .unwrap();
    let mut small = vec![0u8; 8 * 8 * 4];
    gl.read_pixels_rgba8(&mut mem, 0x3_0000, 8, 8).unwrap();
    mem.read(0x3_0000, &mut small).unwrap();
    assert_eq!(pixel_at(&small, 8, 4, 4), [0, 255, 0, 255]); // near green won over far blue
}

fn run_two_pass_fbo_scene(
    gl: &mut GuestGlesContext,
    mem: &GuestMemory,
    vs_len: usize,
    fs_solid_len: usize,
    fs_tex_len: usize,
) -> (Vec<u8>, Vec<u8>) {
    gl.create_surface(16, 16).unwrap();
    let vs = gl
        .compile_shader(mem, ShaderKind::Vertex, 0x1_0000, vs_len)
        .unwrap();
    let fs_solid = gl
        .compile_shader(mem, ShaderKind::Fragment, 0x1_1000, fs_solid_len)
        .unwrap();
    let fs_tex = gl
        .compile_shader(mem, ShaderKind::Fragment, 0x1_2000, fs_tex_len)
        .unwrap();
    let prog_solid = gl.create_program(vs, fs_solid).unwrap();
    let prog_tex = gl.create_program(vs, fs_tex).unwrap();

    // Pass 1: offscreen 8x8 FBO with red lower-left triangle on blue background.
    let fbo_tex = gl.upload_texture_rgba8(mem, 0x2_0000, 8, 8).unwrap();
    gl.set_texture_params(
        fbo_tex,
        TextureParams {
            min_filter: TextureFilter::Nearest,
            mag_filter: TextureFilter::Nearest,
            wrap_s: TextureWrap::ClampToEdge,
            wrap_t: TextureWrap::ClampToEdge,
        },
    )
    .unwrap();
    let fbo = gl.create_framebuffer().unwrap();
    gl.bind_framebuffer(Some(fbo)).unwrap();
    assert_eq!(
        gl.check_framebuffer_status().unwrap(),
        FramebufferStatus::IncompleteMissingAttachment
    );
    gl.framebuffer_texture_2d(Some(fbo_tex)).unwrap();
    assert_eq!(
        gl.check_framebuffer_status().unwrap(),
        FramebufferStatus::Complete
    );
    assert_eq!(gl.active_target_dimensions().unwrap(), (8, 8));

    gl.viewport(0, 0, 8, 8).unwrap();
    gl.clear_color(0.0, 0.0, 1.0, 1.0);
    gl.clear().unwrap();

    let vbo_tri = gl.upload_buffer(mem, 0x2_1000, 60, 20).unwrap();
    gl.use_program(prog_solid).unwrap();
    gl.bind_buffer(vbo_tri).unwrap();
    gl.vertex_attrib_pointer(0, 3, 20, 0).unwrap();
    gl.vertex_attrib_pointer(1, 2, 20, 12).unwrap();
    gl.enable_vertex_attrib_array(0, true).unwrap();
    gl.enable_vertex_attrib_array(1, true).unwrap();
    gl.set_uniform_4f("u_color", [1.0, 0.0, 0.0, 1.0]).unwrap();
    gl.draw_arrays(DrawMode::Triangles, 0, 3).unwrap();

    let mut pass1 = vec![0u8; 8 * 8 * 4];
    let mut mem_tmp = GuestMemory::new();
    mem_tmp
        .map(0x4_0000, 16 * 16 * 4, Perms::READ_WRITE, &[])
        .unwrap();
    gl.read_pixels_rgba8(&mut mem_tmp, 0x4_0000, 8, 8).unwrap();
    mem_tmp.read(0x4_0000, &mut pass1).unwrap();

    // Negative control: sampling currently attached color texture must fail closed.
    gl.set_active_texture(0).unwrap();
    gl.bind_texture(Some(fbo_tex)).unwrap();
    assert_eq!(
        gl.draw_arrays(DrawMode::Triangles, 0, 3),
        Err(GlesError::FramebufferIncomplete(
            FramebufferStatus::IncompleteAttachment
        ))
    );

    // Pass 2: default framebuffer (16x16) samples the rendered FBO texture.
    gl.bind_framebuffer(None).unwrap();
    assert_eq!(gl.active_target_dimensions().unwrap(), (16, 16));
    gl.viewport(0, 0, 16, 16).unwrap();
    gl.clear_color(1.0, 0.0, 1.0, 1.0);
    gl.clear().unwrap();

    let vbo_quad = gl.upload_buffer(mem, 0x2_2000, 80, 20).unwrap();
    let ibo = gl
        .upload_index_buffer(mem, 0x2_3000, 12, IndexType::UnsignedShort)
        .unwrap();
    gl.use_program(prog_tex).unwrap();
    gl.set_active_texture(0).unwrap();
    gl.bind_texture(Some(fbo_tex)).unwrap();
    gl.set_uniform_1i("u_tex", 0).unwrap();
    gl.set_uniform_4f("u_color", [1.0, 1.0, 1.0, 1.0]).unwrap();
    gl.bind_buffer(vbo_quad).unwrap();
    gl.vertex_attrib_pointer(0, 3, 20, 0).unwrap();
    gl.vertex_attrib_pointer(1, 2, 20, 12).unwrap();
    gl.bind_buffer_target(BufferTarget::ElementArrayBuffer, Some(ibo))
        .unwrap();
    gl.draw_elements(DrawMode::Triangles, 6, IndexType::UnsignedShort, 0)
        .unwrap();

    let mut pass2 = vec![0u8; 16 * 16 * 4];
    gl.read_pixels_rgba8(&mut mem_tmp, 0x4_0000, 16, 16)
        .unwrap();
    mem_tmp.read(0x4_0000, &mut pass2).unwrap();

    // FBO negative controls: delete attached texture -> IncompleteAttachment; delete FBO -> unbind.
    gl.bind_framebuffer(Some(fbo)).unwrap();
    gl.delete_texture(fbo_tex).unwrap();
    assert_eq!(
        gl.check_framebuffer_status().unwrap(),
        FramebufferStatus::IncompleteAttachment
    );
    gl.delete_framebuffer(fbo).unwrap();
    assert_eq!(
        gl.delete_framebuffer(fbo),
        Err(GlesError::InvalidFramebuffer(fbo))
    );
    assert_eq!(
        gl.check_framebuffer_status().unwrap(),
        FramebufferStatus::Complete
    );

    (pass1, pass2)
}

#[test]
fn fbo_render_to_texture_and_second_pass_sampling_software_and_angle() {
    let _angle_guard = lock_angle_test();
    let vs = b"#version 300 es\nlayout(location=0) in vec3 a_pos;\nlayout(location=1) in vec2 a_uv;\nout vec2 v_uv;\nvoid main(){gl_Position=vec4(a_pos,1.0);v_uv=a_uv;}\n";
    let fs_solid = b"#version 300 es\nprecision mediump float;\nuniform vec4 u_color;\nout vec4 o_col;\nvoid main(){o_col=u_color;}\n";
    let fs_tex = b"#version 300 es\nprecision mediump float;\nuniform vec4 u_color;\nuniform sampler2D u_tex;\nin vec2 v_uv;\nout vec4 o_col;\nvoid main(){o_col=texture(u_tex,v_uv)*u_color;}\n";

    let tri = f32s_to_bytes(&[
        -1.0, -1.0, 0.0, 0.0, 0.0, 1.0, -1.0, 0.0, 1.0, 0.0, -1.0, 1.0, 0.0, 0.0, 1.0,
    ]);
    let quad = f32s_to_bytes(&[
        -1.0, -1.0, 0.0, 0.0, 0.0, 1.0, -1.0, 0.0, 1.0, 0.0, 1.0, 1.0, 0.0, 1.0, 1.0, -1.0, 1.0,
        0.0, 0.0, 1.0,
    ]);
    let idx = u16s_to_bytes(&[0, 1, 2, 0, 2, 3]);
    let zero_tex = vec![0u8; 8 * 8 * 4];

    let mut mem = GuestMemory::new();
    mem.map(0x1_0000, vs.len(), Perms::READ, vs).unwrap();
    mem.map(0x1_1000, fs_solid.len(), Perms::READ, fs_solid)
        .unwrap();
    mem.map(0x1_2000, fs_tex.len(), Perms::READ, fs_tex)
        .unwrap();
    mem.map(0x2_0000, zero_tex.len(), Perms::READ, &zero_tex)
        .unwrap();
    mem.map(0x2_1000, tri.len(), Perms::READ, &tri).unwrap();
    mem.map(0x2_2000, quad.len(), Perms::READ, &quad).unwrap();
    mem.map(0x2_3000, idx.len(), Perms::READ, &idx).unwrap();

    // Negative controls before creating any FBO.
    let mut sw = GuestGlesContext::new();
    assert_eq!(
        sw.bind_framebuffer(Some(99)),
        Err(GlesError::InvalidFramebuffer(99))
    );
    assert_eq!(
        sw.framebuffer_texture_2d(None),
        Err(GlesError::InvalidFramebuffer(0))
    );

    let (sw_p1, sw_p2) =
        run_two_pass_fbo_scene(&mut sw, &mem, vs.len(), fs_solid.len(), fs_tex.len());
    assert_eq!(pixel_at(&sw_p1, 8, 1, 1), [255, 0, 0, 255]);
    assert_eq!(pixel_at(&sw_p1, 8, 6, 6), [0, 0, 255, 255]);
    assert_eq!(pixel_at(&sw_p2, 16, 2, 2), [255, 0, 0, 255]);
    assert_eq!(pixel_at(&sw_p2, 16, 13, 13), [0, 0, 255, 255]);

    if probe_angle().is_ok() {
        let mut gpu = GuestGlesContext::new();
        gpu.try_enable_angle().unwrap();
        let (gpu_p1, gpu_p2) =
            run_two_pass_fbo_scene(&mut gpu, &mem, vs.len(), fs_solid.len(), fs_tex.len());
        assert_eq!(pixel_at(&gpu_p1, 8, 1, 1), pixel_at(&sw_p1, 8, 1, 1));
        assert_eq!(pixel_at(&gpu_p1, 8, 6, 6), pixel_at(&sw_p1, 8, 6, 6));
        assert_eq!(pixel_at(&gpu_p2, 16, 2, 2), pixel_at(&sw_p2, 16, 2, 2));
        assert_eq!(pixel_at(&gpu_p2, 16, 13, 13), pixel_at(&sw_p2, 16, 13, 13));
    }
}

#[test]
fn angle_vs_software_parity_blend_strip_fan_and_multitex() {
    let _angle_guard = lock_angle_test();
    let vs = b"#version 300 es\nlayout(location=0) in vec2 a_pos;\nlayout(location=1) in vec2 a_uv;\nout vec2 v_uv;\nvoid main(){gl_Position=vec4(a_pos,0.0,1.0);v_uv=a_uv;}\n";
    let fs_solid = b"#version 300 es\nprecision mediump float;\nuniform vec4 u_color;\nout vec4 o_col;\nvoid main(){o_col=u_color;}\n";
    let fs_multi = b"#version 300 es\nprecision mediump float;\nuniform sampler2D u_tex0;\nuniform sampler2D u_tex1;\nin vec2 v_uv;\nout vec4 o_col;\nvoid main(){o_col=texture(u_tex0,v_uv)*texture(u_tex1,v_uv);}\n";

    // Quad vertices for TriangleStrip: BL, BR, TL, TR
    let strip = f32s_to_bytes(&[
        -1.0, -1.0, 0.0, 0.0, 1.0, -1.0, 1.0, 0.0, -1.0, 1.0, 0.0, 1.0, 1.0, 1.0, 1.0, 1.0,
    ]);
    // Quad vertices for TriangleFan: BL, BR, TR, TL
    let fan = f32s_to_bytes(&[
        -1.0, -1.0, 0.0, 0.0, 1.0, -1.0, 1.0, 0.0, 1.0, 1.0, 1.0, 1.0, -1.0, 1.0, 0.0, 1.0,
    ]);
    let tex0 = [
        200u8, 100, 50, 255, // (0,0)
        100, 200, 250, 255, // (1,0)
        50, 100, 200, 255, // (0,1)
        255, 255, 255, 255, // (1,1)
    ];
    let tex1 = [
        128u8, 255, 255, 255, // (0,0): R*0.5
        255, 128, 255, 255, // (1,0): G*0.5
        255, 255, 128, 255, // (0,1): B*0.5
        128, 128, 128, 255, // (1,1): RGB*0.5
    ];

    let mut mem = GuestMemory::new();
    mem.map(0x1_0000, vs.len(), Perms::READ, vs).unwrap();
    mem.map(0x1_1000, fs_solid.len(), Perms::READ, fs_solid)
        .unwrap();
    mem.map(0x1_2000, fs_multi.len(), Perms::READ, fs_multi)
        .unwrap();
    mem.map(0x2_0000, strip.len(), Perms::READ, &strip).unwrap();
    mem.map(0x2_1000, fan.len(), Perms::READ, &fan).unwrap();
    mem.map(0x2_2000, tex0.len(), Perms::READ, &tex0).unwrap();
    mem.map(0x2_3000, tex1.len(), Perms::READ, &tex1).unwrap();
    mem.map(0x3_0000, 16 * 16 * 4, Perms::READ_WRITE, &[])
        .unwrap();

    let run_blend_and_prim = |gl: &mut GuestGlesContext, mem: &mut GuestMemory| {
        gl.create_surface(16, 16).unwrap();
        let vs_id = gl
            .compile_shader(mem, ShaderKind::Vertex, 0x1_0000, vs.len())
            .unwrap();
        let fs_id = gl
            .compile_shader(mem, ShaderKind::Fragment, 0x1_1000, fs_solid.len())
            .unwrap();
        let prog = gl.create_program(vs_id, fs_id).unwrap();
        gl.use_program(prog).unwrap();

        let vbo_strip = gl.upload_buffer(mem, 0x2_0000, strip.len(), 16).unwrap();
        let vbo_fan = gl.upload_buffer(mem, 0x2_1000, fan.len(), 16).unwrap();

        // Alpha-blended TriangleStrip over blue clear.
        gl.clear_color(0.0, 0.0, 1.0, 1.0);
        gl.clear().unwrap();
        gl.set_blend_enabled(true);
        gl.set_blend_func(BlendFactor::SrcAlpha, BlendFactor::OneMinusSrcAlpha);
        gl.bind_buffer(vbo_strip).unwrap();
        gl.vertex_attrib_pointer(0, 2, 16, 0).unwrap();
        gl.vertex_attrib_pointer(1, 2, 16, 8).unwrap();
        gl.enable_vertex_attrib_array(0, true).unwrap();
        gl.enable_vertex_attrib_array(1, true).unwrap();
        gl.set_uniform_4f("u_color", [1.0, 0.0, 0.0, 0.5]).unwrap();
        gl.draw_arrays(DrawMode::TriangleStrip, 0, 4).unwrap();
        let mut strip_fb = vec![0u8; 16 * 16 * 4];
        gl.read_pixels_rgba8(mem, 0x3_0000, 16, 16).unwrap();
        mem.read(0x3_0000, &mut strip_fb).unwrap();

        // Alpha-blended TriangleFan over green clear.
        gl.clear_color(0.0, 1.0, 0.0, 1.0);
        gl.clear().unwrap();
        gl.bind_buffer(vbo_fan).unwrap();
        gl.vertex_attrib_pointer(0, 2, 16, 0).unwrap();
        gl.vertex_attrib_pointer(1, 2, 16, 8).unwrap();
        gl.set_uniform_4f("u_color", [0.0, 0.0, 1.0, 0.5]).unwrap();
        gl.draw_arrays(DrawMode::TriangleFan, 0, 4).unwrap();
        let mut fan_fb = vec![0u8; 16 * 16 * 4];
        gl.read_pixels_rgba8(mem, 0x3_0000, 16, 16).unwrap();
        mem.read(0x3_0000, &mut fan_fb).unwrap();

        (strip_fb, fan_fb, vs_id, vbo_fan)
    };

    let mut sw = GuestGlesContext::new();
    let (sw_strip, sw_fan, _, _) = run_blend_and_prim(&mut sw, &mut mem);
    assert_eq!(pixel_at(&sw_strip, 16, 8, 8), [128, 0, 128, 191]);
    assert_eq!(pixel_at(&sw_fan, 16, 8, 8), [0, 128, 128, 191]);

    if probe_angle().is_ok() {
        let mut gpu = GuestGlesContext::new();
        gpu.try_enable_angle().unwrap();
        let (gpu_strip, gpu_fan, vs_id, vbo_fan) = run_blend_and_prim(&mut gpu, &mut mem);

        // Compare every pixel of strip and fan between software and live ANGLE D3D11 (±1 rounding).
        for y in 0..16 {
            for x in 0..16 {
                let s1 = pixel_at(&sw_strip, 16, x, y);
                let g1 = pixel_at(&gpu_strip, 16, x, y);
                let s2 = pixel_at(&sw_fan, 16, x, y);
                let g2 = pixel_at(&gpu_fan, 16, x, y);
                for c in 0..4 {
                    assert!(
                        (i32::from(s1[c]) - i32::from(g1[c])).abs() <= 1,
                        "strip mismatch at ({x},{y}) ch={c}: sw={s1:?} gpu={g1:?}"
                    );
                    assert!(
                        (i32::from(s2[c]) - i32::from(g2[c])).abs() <= 1,
                        "fan mismatch at ({x},{y}) ch={c}: sw={s2:?} gpu={g2:?}"
                    );
                }
            }
        }

        // Multi-texture units TEXTURE0 + TEXTURE1 on live ANGLE D3D11.
        gpu.set_blend_enabled(false);
        let fs_m = gpu
            .compile_shader(&mem, ShaderKind::Fragment, 0x1_2000, fs_multi.len())
            .unwrap();
        let prog_m = gpu.create_program(vs_id, fs_m).unwrap();
        gpu.use_program(prog_m).unwrap();

        let t0 = gpu.upload_texture_rgba8(&mem, 0x2_2000, 2, 2).unwrap();
        let t1 = gpu.upload_texture_rgba8(&mem, 0x2_3000, 2, 2).unwrap();
        let nearest = TextureParams {
            min_filter: TextureFilter::Nearest,
            mag_filter: TextureFilter::Nearest,
            wrap_s: TextureWrap::ClampToEdge,
            wrap_t: TextureWrap::ClampToEdge,
        };
        gpu.set_texture_params(t0, nearest).unwrap();
        gpu.set_texture_params(t1, nearest).unwrap();
        gpu.set_active_texture(0).unwrap();
        gpu.bind_texture(Some(t0)).unwrap();
        gpu.set_active_texture(1).unwrap();
        gpu.bind_texture(Some(t1)).unwrap();
        assert_eq!(gpu.bound_texture_on_unit(0).unwrap(), Some(t0));
        assert_eq!(gpu.bound_texture_on_unit(1).unwrap(), Some(t1));
        gpu.set_uniform_1i("u_tex0", 0).unwrap();
        gpu.set_uniform_1i("u_tex1", 1).unwrap();
        gpu.bind_buffer(vbo_fan).unwrap();
        gpu.vertex_attrib_pointer(0, 2, 16, 0).unwrap();
        gpu.vertex_attrib_pointer(1, 2, 16, 8).unwrap();
        gpu.draw_arrays(DrawMode::TriangleFan, 0, 4).unwrap();

        let mut multi_fb = vec![0u8; 16 * 16 * 4];
        gpu.read_pixels_rgba8(&mut mem, 0x3_0000, 16, 16).unwrap();
        mem.read(0x3_0000, &mut multi_fb).unwrap();
        let c00 = pixel_at(&multi_fb, 16, 2, 2);
        let c10 = pixel_at(&multi_fb, 16, 13, 2);
        let c01 = pixel_at(&multi_fb, 16, 2, 13);
        let c11 = pixel_at(&multi_fb, 16, 13, 13);
        assert!(
            (i32::from(c00[0]) - 100).abs() <= 1 && c00[1] == 100 && c00[2] == 50,
            "c00={c00:?}"
        );
        assert!(
            c10[0] == 100 && (i32::from(c10[1]) - 100).abs() <= 1 && c10[2] == 250,
            "c10={c10:?}"
        );
        assert!(
            c01[0] == 50 && c01[1] == 100 && (i32::from(c01[2]) - 100).abs() <= 1,
            "c01={c01:?}"
        );
        assert!(
            (i32::from(c11[0]) - 128).abs() <= 1
                && (i32::from(c11[1]) - 128).abs() <= 1
                && (i32::from(c11[2]) - 128).abs() <= 1,
            "c11={c11:?}"
        );
    }
}

#[test]
fn input_queue_resize_swap_and_angle_readback_multiframe_loop() {
    let _angle_guard = lock_angle_test();
    let mut mem = GuestMemory::new();
    let tri = f32s_to_bytes(&[-1.0, -1.0, 1.0, -1.0, -1.0, 1.0]);
    mem.map(0x2_0000, tri.len(), Perms::READ, &tri).unwrap();
    mem.map(0x3_0000, 16 * 16 * 4, Perms::READ_WRITE, &[])
        .unwrap();

    let mut gl = GuestGlesContext::new();
    let _angle_enabled = gl.try_enable_angle().is_ok();
    let mut win = ANativeWindow::new(16, 16, SurfaceFormat::Rgba8888).unwrap();
    let mut queue = InputEventQueue::new(16).unwrap();

    gl.attach_native_window(&win).unwrap();
    setup_basic_program(&mut gl, &mut mem);
    let vbo = gl.upload_buffer(&mem, 0x2_0000, tri.len(), 8).unwrap();
    gl.bind_buffer(vbo).unwrap();
    gl.vertex_attrib_pointer(0, 2, 8, 0).unwrap();
    gl.enable_vertex_attrib_array(0, true).unwrap();

    // Frame 1 (16x16): red triangle over black.
    gl.clear_color(0.0, 0.0, 0.0, 1.0);
    gl.clear().unwrap();
    gl.set_uniform_4f("u_color", [1.0, 0.0, 0.0, 1.0]).unwrap();
    gl.draw_arrays(DrawMode::Triangles, 0, 3).unwrap();
    assert_eq!(gl.swap_buffers(&mut win).unwrap(), 1);
    let mut f1 = vec![0u8; 16 * 16 * 4];
    gl.read_pixels_rgba8(&mut mem, 0x3_0000, 16, 16).unwrap();
    mem.read(0x3_0000, &mut f1).unwrap();
    assert_eq!(pixel_at(&f1, 16, 2, 2), [255, 0, 0, 255]);
    assert_eq!(pixel_at(&f1, 16, 14, 14), [0, 0, 0, 255]);

    // Queue Touch + Resize(12, 10) + Key + Resize(8, 8)
    queue
        .push(InputEvent::Touch {
            action: TouchAction::Down,
            pointer_id: 0,
            x: 0.0,
            y: 1.0,
            timestamp_ns: 100,
        })
        .unwrap();
    queue
        .push(InputEvent::Resize {
            width: 12,
            height: 10,
            timestamp_ns: 200,
        })
        .unwrap();
    queue
        .push(InputEvent::Key {
            action: KeyAction::Down,
            key_code: 42,
            unicode_char: b'g' as u32,
            repeat: false,
            timestamp_ns: 300,
        })
        .unwrap();
    queue
        .push(InputEvent::Resize {
            width: 8,
            height: 8,
            timestamp_ns: 400,
        })
        .unwrap();

    // Frame 2 (12x10): color driven from Touch event (green=1.0).
    let mut touch_g = 0.0f32;
    if let Some(InputEvent::Touch { y, .. }) = queue.dispatch_next_to_window(&mut win).unwrap() {
        touch_g = y;
    }
    assert!(matches!(
        queue.dispatch_next_to_window(&mut win).unwrap(),
        Some(InputEvent::Resize {
            width: 12,
            height: 10,
            ..
        })
    ));
    assert!(gl.sync_native_window(&win).unwrap());
    gl.clear_color(0.0, 0.0, 0.0, 1.0);
    gl.clear().unwrap();
    gl.set_uniform_4f("u_color", [0.0, touch_g, 0.0, 1.0])
        .unwrap();
    gl.draw_arrays(DrawMode::Triangles, 0, 3).unwrap();
    assert_eq!(gl.swap_buffers(&mut win).unwrap(), 2);
    let mut f2 = vec![0u8; 12 * 10 * 4];
    gl.read_pixels_rgba8(&mut mem, 0x3_0000, 12, 10).unwrap();
    mem.read(0x3_0000, &mut f2).unwrap();
    assert_eq!(pixel_at(&f2, 12, 1, 1), [0, 255, 0, 255]);
    assert_eq!(pixel_at(&f2, 12, 10, 8), [0, 0, 0, 255]);

    // Frame 3 (8x8): color driven from Key event (blue=1.0).
    let mut key_b = 0.0f32;
    if let Some(InputEvent::Key { key_code: 42, .. }) =
        queue.dispatch_next_to_window(&mut win).unwrap()
    {
        key_b = 1.0;
    }
    assert!(matches!(
        queue.dispatch_next_to_window(&mut win).unwrap(),
        Some(InputEvent::Resize {
            width: 8,
            height: 8,
            ..
        })
    ));
    assert!(gl.sync_native_window(&win).unwrap());
    gl.clear_color(0.0, 0.0, 0.0, 1.0);
    gl.clear().unwrap();
    gl.set_uniform_4f("u_color", [0.0, 0.0, key_b, 1.0])
        .unwrap();
    gl.draw_arrays(DrawMode::Triangles, 0, 3).unwrap();
    assert_eq!(gl.swap_buffers(&mut win).unwrap(), 3);
    let mut f3 = vec![0u8; 8 * 8 * 4];
    gl.read_pixels_rgba8(&mut mem, 0x3_0000, 8, 8).unwrap();
    mem.read(0x3_0000, &mut f3).unwrap();
    assert_eq!(pixel_at(&f3, 8, 1, 1), [0, 0, 255, 255]);
    assert_eq!(pixel_at(&f3, 8, 6, 6), [0, 0, 0, 255]);

    assert_eq!(win.present_count(), 3);
    assert_eq!(win.resize_count(), 2);
    assert_eq!(queue.processed_count(), 4);
    assert!(queue.is_empty());
}

fn run_rbo_depth_fbo_scene(gl: &mut GuestGlesContext, mem: &mut GuestMemory) -> Vec<u8> {
    gl.create_surface(16, 16).unwrap();
    let vs = b"#version 300 es\nlayout(location=0) in vec3 a_pos;\nvoid main(){gl_Position=vec4(a_pos,1.0);}\n";
    let fs = b"#version 300 es\nprecision mediump float;\nuniform vec4 u_color;\nout vec4 o_col;\nvoid main(){o_col=u_color;}\n";
    let near_quad = f32s_to_bytes(&[
        -1.0, -1.0, -0.6, 1.0, -1.0, -0.6, 1.0, 1.0, -0.6, -1.0, 1.0, -0.6,
    ]);
    let far_quad = f32s_to_bytes(&[
        -1.0, -1.0, 0.6, 1.0, -1.0, 0.6, 1.0, 1.0, 0.6, -1.0, 1.0, 0.6,
    ]);
    let idx = u16s_to_bytes(&[0, 1, 2, 0, 2, 3]);
    let zero_tex = vec![0u8; 16 * 16 * 4];

    mem.map(0x1_0000, vs.len(), Perms::READ, vs).unwrap();
    mem.map(0x1_1000, fs.len(), Perms::READ, fs).unwrap();
    mem.map(0x2_0000, zero_tex.len(), Perms::READ, &zero_tex)
        .unwrap();
    mem.map(0x2_1000, near_quad.len(), Perms::READ, &near_quad)
        .unwrap();
    mem.map(0x2_2000, far_quad.len(), Perms::READ, &far_quad)
        .unwrap();
    mem.map(0x2_3000, idx.len(), Perms::READ, &idx).unwrap();
    mem.map(0x3_0000, 16 * 16 * 4, Perms::READ_WRITE, &[])
        .unwrap();

    let vs_id = gl
        .compile_shader(mem, ShaderKind::Vertex, 0x1_0000, vs.len())
        .unwrap();
    let fs_id = gl
        .compile_shader(mem, ShaderKind::Fragment, 0x1_1000, fs.len())
        .unwrap();
    let prog = gl.create_program(vs_id, fs_id).unwrap();
    gl.use_program(prog).unwrap();

    // Negative controls before creating RBO/FBO.
    assert_eq!(
        gl.bind_renderbuffer(Some(777)),
        Err(GlesError::InvalidRenderbuffer(777))
    );
    assert_eq!(
        gl.renderbuffer_storage(RenderbufferFormat::DepthComponent24, 16, 16),
        Err(GlesError::InvalidRenderbuffer(0))
    );

    let fbo = gl.create_framebuffer().unwrap();
    gl.bind_framebuffer(Some(fbo)).unwrap();
    let color_rbo = gl.create_renderbuffer().unwrap();
    gl.bind_renderbuffer(Some(color_rbo)).unwrap();
    gl.renderbuffer_storage(RenderbufferFormat::Rgba8, 16, 16)
        .unwrap();

    // Format mismatch: attaching Rgba8 RBO to Depth must fail closed.
    assert_eq!(
        gl.framebuffer_renderbuffer(FramebufferAttachment::Depth, Some(color_rbo)),
        Err(GlesError::FramebufferIncomplete(
            FramebufferStatus::IncompleteAttachment
        ))
    );
    // Attaching Depth24 RBO to Color0 must fail closed.
    let depth_rbo = gl.create_renderbuffer().unwrap();
    gl.bind_renderbuffer(Some(depth_rbo)).unwrap();
    gl.renderbuffer_storage(RenderbufferFormat::DepthComponent24, 16, 16)
        .unwrap();
    assert_eq!(
        gl.framebuffer_renderbuffer(FramebufferAttachment::Color0, Some(depth_rbo)),
        Err(GlesError::FramebufferIncomplete(
            FramebufferStatus::IncompleteAttachment
        ))
    );

    // Dimension mismatch: 8x8 depth RBO with 16x16 color RBO -> IncompleteAttachment.
    let small_depth_rbo = gl.create_renderbuffer().unwrap();
    gl.bind_renderbuffer(Some(small_depth_rbo)).unwrap();
    gl.renderbuffer_storage(RenderbufferFormat::DepthComponent16, 8, 8)
        .unwrap();
    gl.framebuffer_renderbuffer(FramebufferAttachment::Color0, Some(color_rbo))
        .unwrap();
    gl.framebuffer_renderbuffer(FramebufferAttachment::Depth, Some(small_depth_rbo))
        .unwrap();
    assert_eq!(
        gl.check_framebuffer_status().unwrap(),
        FramebufferStatus::IncompleteAttachment
    );

    // Valid FBO: Rgba8 color RBO + DepthComponent24 RBO (16x16).
    gl.framebuffer_renderbuffer(FramebufferAttachment::Depth, Some(depth_rbo))
        .unwrap();
    assert_eq!(
        gl.check_framebuffer_status().unwrap(),
        FramebufferStatus::Complete
    );

    let vbo_near = gl
        .upload_buffer(mem, 0x2_1000, near_quad.len(), 12)
        .unwrap();
    let vbo_far = gl.upload_buffer(mem, 0x2_2000, far_quad.len(), 12).unwrap();
    let ibo = gl
        .upload_index_buffer(mem, 0x2_3000, idx.len(), IndexType::UnsignedShort)
        .unwrap();
    gl.bind_buffer_target(BufferTarget::ElementArrayBuffer, Some(ibo))
        .unwrap();

    gl.clear_color(0.0, 0.0, 0.0, 1.0);
    gl.clear_depth(1.0);
    gl.clear_mask(true, true).unwrap();
    gl.set_depth_test(true);
    gl.set_depth_func(DepthFunc::Less);

    // Near red drawn first, far blue drawn second -> near red must win.
    gl.bind_buffer(vbo_near).unwrap();
    gl.vertex_attrib_pointer(0, 3, 12, 0).unwrap();
    gl.enable_vertex_attrib_array(0, true).unwrap();
    gl.set_uniform_4f("u_color", [1.0, 0.0, 0.0, 1.0]).unwrap();
    gl.draw_elements(DrawMode::Triangles, 6, IndexType::UnsignedShort, 0)
        .unwrap();

    gl.bind_buffer(vbo_far).unwrap();
    gl.vertex_attrib_pointer(0, 3, 12, 0).unwrap();
    gl.set_uniform_4f("u_color", [0.0, 0.0, 1.0, 1.0]).unwrap();
    gl.draw_elements(DrawMode::Triangles, 6, IndexType::UnsignedShort, 0)
        .unwrap();

    let mut fb = vec![0u8; 16 * 16 * 4];
    gl.read_pixels_rgba8(mem, 0x3_0000, 16, 16).unwrap();
    mem.read(0x3_0000, &mut fb).unwrap();

    // Depth24Stencil8 attachment lifecycle + delete negative controls.
    let ds_rbo = gl.create_renderbuffer().unwrap();
    gl.bind_renderbuffer(Some(ds_rbo)).unwrap();
    gl.renderbuffer_storage(RenderbufferFormat::Depth24Stencil8, 16, 16)
        .unwrap();
    gl.framebuffer_renderbuffer(FramebufferAttachment::Depth, None)
        .unwrap();
    gl.framebuffer_renderbuffer(FramebufferAttachment::DepthStencil, Some(ds_rbo))
        .unwrap();
    assert_eq!(
        gl.check_framebuffer_status().unwrap(),
        FramebufferStatus::Complete
    );
    gl.delete_renderbuffer(ds_rbo).unwrap();
    assert_eq!(
        gl.check_framebuffer_status().unwrap(),
        FramebufferStatus::IncompleteAttachment
    );
    assert_eq!(
        gl.delete_renderbuffer(ds_rbo),
        Err(GlesError::InvalidRenderbuffer(ds_rbo))
    );
    gl.delete_renderbuffer(small_depth_rbo).unwrap();
    gl.delete_renderbuffer(depth_rbo).unwrap();
    gl.delete_renderbuffer(color_rbo).unwrap();
    gl.delete_framebuffer(fbo).unwrap();

    fb
}

#[test]
fn rbo_backed_fbo_depth_test_software_and_angle() {
    let _angle_guard = lock_angle_test();
    let mut sw_mem = GuestMemory::new();
    let mut sw = GuestGlesContext::new();
    let sw_fb = run_rbo_depth_fbo_scene(&mut sw, &mut sw_mem);
    assert_eq!(pixel_at(&sw_fb, 16, 4, 4), [255, 0, 0, 255]);
    assert_eq!(pixel_at(&sw_fb, 16, 12, 12), [255, 0, 0, 255]);

    if probe_angle().is_ok() {
        let mut gpu_mem = GuestMemory::new();
        let mut gpu = GuestGlesContext::new();
        gpu.try_enable_angle().unwrap();
        let gpu_fb = run_rbo_depth_fbo_scene(&mut gpu, &mut gpu_mem);
        assert_eq!(gpu_fb, sw_fb);
    }
}

#[test]
fn indexed_u8_u16_u32_interleaved_stride_offset_parity_software_and_angle() {
    let _angle_guard = lock_angle_test();
    let vs = b"#version 300 es\nlayout(location=0) in vec2 a_pos;\nlayout(location=1) in vec2 a_uv;\nlayout(location=2) in vec4 a_col;\nout vec4 v_col;\nvoid main(){gl_Position=vec4(a_pos,0.0,1.0);v_col=a_col;}\n";
    let fs = b"#version 300 es\nprecision mediump float;\nin vec4 v_col;\nout vec4 o_col;\nvoid main(){o_col=v_col;}\n";

    // Interleaved layout (stride = 36 bytes): pad(f32=4) + pos(vec2=8) + uv(vec2=8) + color(vec4=16)
    let interleaved = f32s_to_bytes(&[
        99.0, -1.0, -1.0, 0.0, 0.0, 1.0, 0.0, 0.0, 1.0, // v0: BL red
        88.0, 1.0, -1.0, 1.0, 0.0, 0.0, 1.0, 0.0, 1.0, // v1: BR green
        77.0, 1.0, 1.0, 1.0, 1.0, 0.0, 0.0, 1.0, 1.0, // v2: TR blue
        66.0, -1.0, 1.0, 0.0, 1.0, 1.0, 1.0, 0.0, 1.0, // v3: TL yellow
    ]);
    // Prepend dummy unused index slot to verify non-zero byte_offset for u8/u16/u32.
    let idx_u8: [u8; 7] = [3, 0, 1, 2, 0, 2, 3];
    let idx_u16 = u16s_to_bytes(&[3, 0, 1, 2, 0, 2, 3]);
    let idx_u32 = u32s_to_bytes(&[3, 0, 1, 2, 0, 2, 3]);

    let mut mem = GuestMemory::new();
    mem.map(0x1_0000, vs.len(), Perms::READ, vs).unwrap();
    mem.map(0x1_1000, fs.len(), Perms::READ, fs).unwrap();
    mem.map(0x2_0000, interleaved.len(), Perms::READ, &interleaved)
        .unwrap();
    mem.map(0x2_1000, idx_u8.len(), Perms::READ, &idx_u8)
        .unwrap();
    mem.map(0x2_2000, idx_u16.len(), Perms::READ, &idx_u16)
        .unwrap();
    mem.map(0x2_3000, idx_u32.len(), Perms::READ, &idx_u32)
        .unwrap();
    mem.map(0x3_0000, 16 * 16 * 4, Perms::READ_WRITE, &[])
        .unwrap();

    let run_all = |gl: &mut GuestGlesContext, mem: &mut GuestMemory| -> Vec<Vec<u8>> {
        gl.create_surface(16, 16).unwrap();
        let vs_id = gl
            .compile_shader(mem, ShaderKind::Vertex, 0x1_0000, vs.len())
            .unwrap();
        let fs_id = gl
            .compile_shader(mem, ShaderKind::Fragment, 0x1_1000, fs.len())
            .unwrap();
        let prog = gl.create_program(vs_id, fs_id).unwrap();
        gl.use_program(prog).unwrap();

        let vbo = gl
            .upload_buffer(mem, 0x2_0000, interleaved.len(), 36)
            .unwrap();
        gl.bind_buffer(vbo).unwrap();
        gl.vertex_attrib_pointer(0, 2, 36, 4).unwrap();
        gl.vertex_attrib_pointer(1, 2, 36, 12).unwrap();
        gl.vertex_attrib_pointer(2, 4, 36, 20).unwrap();
        gl.enable_vertex_attrib_array(0, true).unwrap();
        gl.enable_vertex_attrib_array(1, true).unwrap();
        gl.enable_vertex_attrib_array(2, true).unwrap();

        let mut out = Vec::new();
        for (addr, len, itype, byte_offset) in [
            (0x2_1000, idx_u8.len(), IndexType::UnsignedByte, 1),
            (0x2_2000, idx_u16.len(), IndexType::UnsignedShort, 2),
            (0x2_3000, idx_u32.len(), IndexType::UnsignedInt, 4),
        ] {
            let ibo = gl.upload_index_buffer(mem, addr, len, itype).unwrap();
            gl.bind_buffer_target(BufferTarget::ElementArrayBuffer, Some(ibo))
                .unwrap();
            gl.clear_color(0.0, 0.0, 0.0, 1.0);
            gl.clear().unwrap();
            gl.draw_elements(DrawMode::Triangles, 6, itype, byte_offset)
                .unwrap();
            let mut fb = vec![0u8; 16 * 16 * 4];
            gl.read_pixels_rgba8(mem, 0x3_0000, 16, 16).unwrap();
            mem.read(0x3_0000, &mut fb).unwrap();
            out.push(fb);
        }
        out
    };

    let mut sw = GuestGlesContext::new();
    let sw_frames = run_all(&mut sw, &mut mem);
    assert_eq!(sw_frames[0], sw_frames[1]);
    assert_eq!(sw_frames[1], sw_frames[2]);

    if probe_angle().is_ok() {
        let mut gpu = GuestGlesContext::new();
        gpu.try_enable_angle().unwrap();
        let gpu_frames = run_all(&mut gpu, &mut mem);
        assert_eq!(gpu_frames[0], gpu_frames[1]);
        assert_eq!(gpu_frames[1], gpu_frames[2]);
        for y in 0..16 {
            for x in 0..16 {
                let s = pixel_at(&sw_frames[0], 16, x, y);
                let g = pixel_at(&gpu_frames[0], 16, x, y);
                for c in 0..4 {
                    assert!(
                        (i32::from(s[c]) - i32::from(g[c])).abs() <= 2,
                        "interleaved mismatch at ({x},{y}) ch={c}: sw={s:?} gpu={g:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn hidden_win32_hwnd_window_surface_swap_resize_and_readback() {
    let _angle_guard = lock_angle_test();

    // Negative control: software-only context cannot create a host Win32 HWND surface.
    let mut sw = GuestGlesContext::new();
    assert!(matches!(
        sw.create_hidden_window_surface(16, 16),
        Err(GlesError::AngleUnavailable(_))
    ));
    assert_eq!(sw.angle_window_is_hidden(), None);

    if probe_angle().is_err() {
        return;
    }

    let mut mem = GuestMemory::new();
    let tri = f32s_to_bytes(&[-1.0, -1.0, 1.0, -1.0, -1.0, 1.0]);
    mem.map(0x2_0000, tri.len(), Perms::READ, &tri).unwrap();
    mem.map(0x3_0000, 16 * 16 * 4, Perms::READ_WRITE, &[])
        .unwrap();

    let mut gl = GuestGlesContext::new();
    gl.try_enable_angle().unwrap();
    gl.create_hidden_window_surface(16, 16).unwrap();
    assert_eq!(gl.angle_window_is_hidden(), Some(true));
    assert_eq!(gl.surface_dimensions(), Some((16, 16)));

    setup_basic_program(&mut gl, &mut mem);
    let vbo = gl.upload_buffer(&mem, 0x2_0000, tri.len(), 8).unwrap();
    gl.bind_buffer(vbo).unwrap();
    gl.vertex_attrib_pointer(0, 2, 8, 0).unwrap();
    gl.enable_vertex_attrib_array(0, true).unwrap();

    // Frame 1 (16x16 hidden HWND): magenta sentinel clear + red guest triangle -> readback -> swap.
    gl.clear_color(1.0, 0.0, 1.0, 1.0);
    gl.clear().unwrap();
    gl.set_uniform_4f("u_color", [1.0, 0.0, 0.0, 1.0]).unwrap();
    gl.draw_arrays(DrawMode::Triangles, 0, 3).unwrap();
    let mut fb16 = vec![0u8; 16 * 16 * 4];
    gl.read_pixels_rgba8(&mut mem, 0x3_0000, 16, 16).unwrap();
    mem.read(0x3_0000, &mut fb16).unwrap();
    assert_eq!(pixel_at(&fb16, 16, 1, 1), [255, 0, 0, 255]);
    assert_eq!(pixel_at(&fb16, 16, 14, 14), [255, 0, 255, 255]);
    gl.angle_swap_buffers().unwrap();

    // Frame 2 (resize hidden HWND 16x16 -> 12x10): still hidden, blue triangle -> readback -> swap.
    gl.create_hidden_window_surface(12, 10).unwrap();
    assert_eq!(gl.angle_window_is_hidden(), Some(true));
    assert_eq!(gl.surface_dimensions(), Some((12, 10)));
    gl.clear_color(0.0, 0.0, 0.0, 1.0);
    gl.clear().unwrap();
    gl.set_uniform_4f("u_color", [0.0, 0.0, 1.0, 1.0]).unwrap();
    gl.draw_arrays(DrawMode::Triangles, 0, 3).unwrap();
    let mut fb12 = vec![0u8; 12 * 10 * 4];
    gl.read_pixels_rgba8(&mut mem, 0x3_0000, 12, 10).unwrap();
    mem.read(0x3_0000, &mut fb12).unwrap();
    assert_eq!(pixel_at(&fb12, 12, 1, 1), [0, 0, 255, 255]);
    assert_eq!(pixel_at(&fb12, 12, 10, 8), [0, 0, 0, 255]);
    gl.angle_swap_buffers().unwrap();
}

fn run_stencil_mask_scene(gl: &mut GuestGlesContext, mem: &mut GuestMemory) -> Vec<u8> {
    gl.create_surface(16, 16).unwrap();
    let vs = b"#version 300 es\nlayout(location=0) in vec2 a_pos;\nvoid main(){gl_Position=vec4(a_pos,0.0,1.0);}\n";
    let fs = b"#version 300 es\nprecision mediump float;\nuniform vec4 u_color;\nout vec4 o_col;\nvoid main(){o_col=u_color;}\n";
    let tri = f32s_to_bytes(&[-1.0, -1.0, 1.0, -1.0, -1.0, 1.0]);
    let quad = f32s_to_bytes(&[-1.0, -1.0, 1.0, -1.0, 1.0, 1.0, -1.0, 1.0]);
    let idx = u16s_to_bytes(&[0, 1, 2, 0, 2, 3]);

    mem.map(0x1_0000, vs.len(), Perms::READ, vs).unwrap();
    mem.map(0x1_1000, fs.len(), Perms::READ, fs).unwrap();
    mem.map(0x2_0000, tri.len(), Perms::READ, &tri).unwrap();
    mem.map(0x2_1000, quad.len(), Perms::READ, &quad).unwrap();
    mem.map(0x2_2000, idx.len(), Perms::READ, &idx).unwrap();
    mem.map(0x3_0000, 16 * 16 * 4, Perms::READ_WRITE, &[])
        .unwrap();

    let vs_id = gl
        .compile_shader(mem, ShaderKind::Vertex, 0x1_0000, vs.len())
        .unwrap();
    let fs_id = gl
        .compile_shader(mem, ShaderKind::Fragment, 0x1_1000, fs.len())
        .unwrap();
    let prog = gl.create_program(vs_id, fs_id).unwrap();
    gl.use_program(prog).unwrap();

    let vbo_tri = gl.upload_buffer(mem, 0x2_0000, tri.len(), 8).unwrap();
    let vbo_quad = gl.upload_buffer(mem, 0x2_1000, quad.len(), 8).unwrap();
    let ibo = gl
        .upload_index_buffer(mem, 0x2_2000, idx.len(), IndexType::UnsignedShort)
        .unwrap();
    gl.bind_buffer_target(BufferTarget::ElementArrayBuffer, Some(ibo))
        .unwrap();

    gl.clear_color(0.0, 0.0, 0.0, 1.0);
    gl.clear_depth(1.0);
    gl.clear_stencil(0);
    gl.stencil_mask(0xff);
    gl.clear_mask_all(true, true, true).unwrap();

    // Pass 1: write stencil = 1 in lower-left triangle only (color writes disabled).
    gl.set_stencil_test(true);
    gl.stencil_func(StencilFunc::Always, 1, 0xff);
    gl.stencil_op(StencilOp::Keep, StencilOp::Keep, StencilOp::Replace);
    gl.set_color_mask(false, false, false, false);
    gl.bind_buffer(vbo_tri).unwrap();
    gl.vertex_attrib_pointer(0, 2, 8, 0).unwrap();
    gl.enable_vertex_attrib_array(0, true).unwrap();
    gl.set_uniform_4f("u_color", [1.0, 0.0, 0.0, 1.0]).unwrap();
    gl.draw_arrays(DrawMode::Triangles, 0, 3).unwrap();

    // Pass 2: draw green fullscreen quad only where stencil == 1.
    gl.set_color_mask(true, true, true, true);
    gl.stencil_func(StencilFunc::Equal, 1, 0xff);
    gl.stencil_op(StencilOp::Keep, StencilOp::Keep, StencilOp::Keep);
    gl.bind_buffer(vbo_quad).unwrap();
    gl.vertex_attrib_pointer(0, 2, 8, 0).unwrap();
    gl.set_uniform_4f("u_color", [0.0, 1.0, 0.0, 1.0]).unwrap();
    gl.draw_elements(DrawMode::Triangles, 6, IndexType::UnsignedShort, 0)
        .unwrap();

    let mut fb = vec![0u8; 16 * 16 * 4];
    gl.read_pixels_rgba8(mem, 0x3_0000, 16, 16).unwrap();
    mem.read(0x3_0000, &mut fb).unwrap();
    fb
}

#[test]
fn stencil_test_ops_and_mask_parity_software_and_angle() {
    let _angle_guard = lock_angle_test();
    let mut sw_mem = GuestMemory::new();
    let mut sw = GuestGlesContext::new();
    let sw_fb = run_stencil_mask_scene(&mut sw, &mut sw_mem);
    assert_eq!(pixel_at(&sw_fb, 16, 2, 2), [0, 255, 0, 255]);
    assert_eq!(pixel_at(&sw_fb, 16, 13, 13), [0, 0, 0, 255]);
    assert!(sw.draw_stats().fragments_stencil_rejected > 0);
    let sw_stencil = sw.read_stencil_u8(16, 16).unwrap();
    assert_eq!(sw_stencil[2 * 16 + 2], 1);
    assert_eq!(sw_stencil[13 * 16 + 13], 0);

    // Software stencil mask + Incr + NotEqual + Invert verification.
    sw.stencil_mask(0x02);
    sw.stencil_func(StencilFunc::NotEqual, 99, 0xff);
    sw.stencil_op(StencilOp::Keep, StencilOp::Keep, StencilOp::Invert);
    sw.draw_elements(DrawMode::Triangles, 6, IndexType::UnsignedShort, 0)
        .unwrap();
    let s2 = sw.read_stencil_u8(16, 16).unwrap();
    // bit 1 flipped (0 -> 2), bit 0 preserved (1 -> 3 in tri, 0 -> 2 outside).
    assert_eq!(s2[2 * 16 + 2], 3);
    assert_eq!(s2[13 * 16 + 13], 2);

    if probe_angle().is_ok() {
        let mut gpu_mem = GuestMemory::new();
        let mut gpu = GuestGlesContext::new();
        gpu.try_enable_angle().unwrap();
        let gpu_fb = run_stencil_mask_scene(&mut gpu, &mut gpu_mem);
        assert_eq!(gpu_fb, sw_fb);
    }
}

#[test]
fn uniform_3f_mat3_rgb8_unpack_alignment_and_command_dispatch() {
    let _angle_guard = lock_angle_test();
    let vs = b"#version 300 es\nlayout(location=0) in vec2 a_pos;\nlayout(location=1) in vec2 a_uv;\nuniform mat3 u_mat3;\nout vec2 v_uv;\nvoid main(){vec3 p=u_mat3*vec3(a_pos,1.0);gl_Position=vec4(p.xy,0.0,1.0);v_uv=a_uv;}\n";
    let fs_rgb = b"#version 300 es\nprecision mediump float;\nuniform vec3 u_rgb;\nout vec4 o_col;\nvoid main(){o_col=vec4(u_rgb,1.0);}\n";
    let fs_tex = b"#version 300 es\nprecision mediump float;\nuniform sampler2D u_tex;\nin vec2 v_uv;\nout vec4 o_col;\nvoid main(){o_col=texture(u_tex,v_uv);}\n";
    let quad = f32s_to_bytes(&[
        -1.0, -1.0, 0.0, 0.0, 1.0, -1.0, 1.0, 0.0, 1.0, 1.0, 1.0, 1.0, -1.0, 1.0, 0.0, 1.0,
    ]);
    let idx = u16s_to_bytes(&[0, 1, 2, 0, 2, 3]);
    // 3x2 RGB8 with GL_UNPACK_ALIGNMENT = 4: row stride = 12 bytes (9 data + 3 pad).
    let rgb8_padded: [u8; 21] = [
        255, 0, 0, 0, 255, 0, 0, 0, 255, // row 0: R, G, B
        0xaa, 0xbb, 0xcc, // padding (must be ignored!)
        255, 255, 0, 0, 255, 255, 255, 0, 255, // row 1: Y, C, M
    ];

    let mut mem = GuestMemory::new();
    mem.map(0x1_0000, vs.len(), Perms::READ, vs).unwrap();
    mem.map(0x1_1000, fs_rgb.len(), Perms::READ, fs_rgb)
        .unwrap();
    mem.map(0x1_2000, fs_tex.len(), Perms::READ, fs_tex)
        .unwrap();
    mem.map(0x2_0000, quad.len(), Perms::READ, &quad).unwrap();
    mem.map(0x2_1000, idx.len(), Perms::READ, &idx).unwrap();
    mem.map(0x2_2000, rgb8_padded.len(), Perms::READ, &rgb8_padded)
        .unwrap();
    mem.map(0x3_0000, 6 * 4 * 4, Perms::READ_WRITE, &[])
        .unwrap();

    let run_cmd_sequence =
        |gl: &mut GuestGlesContext, mem: &mut GuestMemory| -> (Vec<u8>, Vec<u8>) {
            // Invalid unpack alignment rejected fail-closed.
            assert!(matches!(
                gl.dispatch_command(mem, &GlesCommand::PixelStoreUnpackAlignment(3)),
                Err(GlesError::InvalidAttribSpec(_))
            ));
            gl.dispatch_command(
                mem,
                &GlesCommand::CreateSurface {
                    width: 6,
                    height: 4,
                },
            )
            .unwrap();
            let GlesCommandResult::Handle(vs_id) = gl
                .dispatch_command(
                    mem,
                    &GlesCommand::CompileShader {
                        kind: ShaderKind::Vertex,
                        source_addr: 0x1_0000,
                        source_len: vs.len(),
                    },
                )
                .unwrap()
            else {
                panic!("expected shader handle");
            };
            let GlesCommandResult::Handle(fs_rgb_id) = gl
                .dispatch_command(
                    mem,
                    &GlesCommand::CompileShader {
                        kind: ShaderKind::Fragment,
                        source_addr: 0x1_1000,
                        source_len: fs_rgb.len(),
                    },
                )
                .unwrap()
            else {
                panic!("expected shader handle");
            };
            let GlesCommandResult::Handle(fs_tex_id) = gl
                .dispatch_command(
                    mem,
                    &GlesCommand::CompileShader {
                        kind: ShaderKind::Fragment,
                        source_addr: 0x1_2000,
                        source_len: fs_tex.len(),
                    },
                )
                .unwrap()
            else {
                panic!("expected shader handle");
            };
            let GlesCommandResult::Handle(prog_rgb) = gl
                .dispatch_command(
                    mem,
                    &GlesCommand::CreateProgram {
                        vs: vs_id,
                        fs: fs_rgb_id,
                    },
                )
                .unwrap()
            else {
                panic!("expected program handle");
            };
            let GlesCommandResult::Handle(prog_tex) = gl
                .dispatch_command(
                    mem,
                    &GlesCommand::CreateProgram {
                        vs: vs_id,
                        fs: fs_tex_id,
                    },
                )
                .unwrap()
            else {
                panic!("expected program handle");
            };
            let GlesCommandResult::Handle(vbo) = gl
                .dispatch_command(
                    mem,
                    &GlesCommand::UploadBuffer {
                        target: BufferTarget::ArrayBuffer,
                        addr: 0x2_0000,
                        byte_len: quad.len(),
                        stride_bytes: 16,
                    },
                )
                .unwrap()
            else {
                panic!("expected vbo handle");
            };
            let GlesCommandResult::Handle(ibo) = gl
                .dispatch_command(
                    mem,
                    &GlesCommand::UploadIndexBuffer {
                        addr: 0x2_1000,
                        byte_len: idx.len(),
                        index_type: IndexType::UnsignedShort,
                    },
                )
                .unwrap()
            else {
                panic!("expected ibo handle");
            };

            gl.dispatch_command(mem, &GlesCommand::UseProgram(prog_rgb))
                .unwrap();
            gl.dispatch_command(
                mem,
                &GlesCommand::BindBuffer {
                    target: BufferTarget::ArrayBuffer,
                    buffer: Some(vbo),
                },
            )
            .unwrap();
            gl.dispatch_command(
                mem,
                &GlesCommand::BindBuffer {
                    target: BufferTarget::ElementArrayBuffer,
                    buffer: Some(ibo),
                },
            )
            .unwrap();
            gl.dispatch_command(
                mem,
                &GlesCommand::VertexAttribPointer {
                    location: 0,
                    size: 2,
                    stride: 16,
                    offset: 0,
                },
            )
            .unwrap();
            gl.dispatch_command(
                mem,
                &GlesCommand::VertexAttribPointer {
                    location: 1,
                    size: 2,
                    stride: 16,
                    offset: 8,
                },
            )
            .unwrap();
            gl.dispatch_command(
                mem,
                &GlesCommand::EnableVertexAttribArray {
                    location: 0,
                    enabled: true,
                },
            )
            .unwrap();
            gl.dispatch_command(
                mem,
                &GlesCommand::EnableVertexAttribArray {
                    location: 1,
                    enabled: true,
                },
            )
            .unwrap();
            gl.dispatch_command(
                mem,
                &GlesCommand::ClearColor {
                    r: 0.0,
                    g: 0.0,
                    b: 0.0,
                    a: 1.0,
                },
            )
            .unwrap();
            gl.dispatch_command(
                mem,
                &GlesCommand::Clear {
                    color: true,
                    depth: false,
                    stencil: false,
                },
            )
            .unwrap();

            // Column-major mat3 translating X by +1.0 (right half only).
            #[rustfmt::skip]
        let mat3_shift: [f32; 9] = [
            1.0, 0.0, 0.0,
            0.0, 1.0, 0.0,
            1.0, 0.0, 1.0,
        ];
            gl.dispatch_command(
                mem,
                &GlesCommand::SetUniformMat3fv {
                    name: "u_mat3".to_owned(),
                    value: mat3_shift,
                },
            )
            .unwrap();
            gl.dispatch_command(
                mem,
                &GlesCommand::SetUniform3f {
                    name: "u_rgb".to_owned(),
                    value: [1.0, 0.5, 0.0],
                },
            )
            .unwrap();
            gl.dispatch_command(
                mem,
                &GlesCommand::DrawElements {
                    mode: DrawMode::Triangles,
                    count: 6,
                    index_type: IndexType::UnsignedShort,
                    byte_offset: 0,
                },
            )
            .unwrap();
            gl.dispatch_command(
                mem,
                &GlesCommand::ReadPixelsRgba8 {
                    dst_addr: 0x3_0000,
                    width: 6,
                    height: 4,
                },
            )
            .unwrap();
            let mut mat3_fb = vec![0u8; 6 * 4 * 4];
            mem.read(0x3_0000, &mut mat3_fb).unwrap();

            // Upload 3x2 RGB8 with unpack alignment = 4 and sample on full 6x4 quad (identity mat3).
            gl.dispatch_command(mem, &GlesCommand::UseProgram(prog_tex))
                .unwrap();
            gl.dispatch_command(
                mem,
                &GlesCommand::SetUniformMat3fv {
                    name: "u_mat3".to_owned(),
                    value: [1.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 1.0],
                },
            )
            .unwrap();
            gl.dispatch_command(mem, &GlesCommand::PixelStoreUnpackAlignment(4))
                .unwrap();
            let GlesCommandResult::Handle(tex) = gl
                .dispatch_command(
                    mem,
                    &GlesCommand::UploadTextureRgb8 {
                        addr: 0x2_2000,
                        width: 3,
                        height: 2,
                    },
                )
                .unwrap()
            else {
                panic!("expected texture handle");
            };
            gl.dispatch_command(
                mem,
                &GlesCommand::SetTextureParams {
                    texture: tex,
                    params: TextureParams {
                        min_filter: TextureFilter::Nearest,
                        mag_filter: TextureFilter::Nearest,
                        wrap_s: TextureWrap::ClampToEdge,
                        wrap_t: TextureWrap::ClampToEdge,
                    },
                },
            )
            .unwrap();
            gl.dispatch_command(mem, &GlesCommand::SetActiveTexture(0))
                .unwrap();
            gl.dispatch_command(mem, &GlesCommand::BindTexture(Some(tex)))
                .unwrap();
            gl.dispatch_command(
                mem,
                &GlesCommand::SetUniform1i {
                    name: "u_tex".to_owned(),
                    value: 0,
                },
            )
            .unwrap();
            gl.dispatch_command(
                mem,
                &GlesCommand::DrawElements {
                    mode: DrawMode::Triangles,
                    count: 6,
                    index_type: IndexType::UnsignedShort,
                    byte_offset: 0,
                },
            )
            .unwrap();
            gl.dispatch_command(
                mem,
                &GlesCommand::ReadPixelsRgba8 {
                    dst_addr: 0x3_0000,
                    width: 6,
                    height: 4,
                },
            )
            .unwrap();
            let mut rgb_fb = vec![0u8; 6 * 4 * 4];
            mem.read(0x3_0000, &mut rgb_fb).unwrap();

            assert_eq!(
                gl.dispatch_command(mem, &GlesCommand::CheckFramebufferStatus)
                    .unwrap(),
                GlesCommandResult::FramebufferStatus(FramebufferStatus::Complete)
            );
            (mat3_fb, rgb_fb)
        };

    let mut sw = GuestGlesContext::new();
    let (_sw_mat3, sw_rgb) = run_cmd_sequence(&mut sw, &mut mem);
    assert_eq!(pixel_at(&sw_rgb, 6, 0, 0), [255, 0, 0, 255]);
    assert_eq!(pixel_at(&sw_rgb, 6, 2, 0), [0, 255, 0, 255]);
    assert_eq!(pixel_at(&sw_rgb, 6, 4, 0), [0, 0, 255, 255]);
    assert_eq!(pixel_at(&sw_rgb, 6, 0, 2), [255, 255, 0, 255]);
    assert_eq!(pixel_at(&sw_rgb, 6, 2, 2), [0, 255, 255, 255]);
    assert_eq!(pixel_at(&sw_rgb, 6, 4, 2), [255, 0, 255, 255]);

    if probe_angle().is_ok() {
        let mut gpu = GuestGlesContext::new();
        gpu.try_enable_angle().unwrap();
        let (gpu_mat3, gpu_rgb) = run_cmd_sequence(&mut gpu, &mut mem);
        // Live GPU vertex shader executed u_mat3 translation and u_rgb output.
        assert_eq!(pixel_at(&gpu_mat3, 6, 1, 2), [0, 0, 0, 255]);
        assert_eq!(pixel_at(&gpu_mat3, 6, 4, 2), [255, 128, 0, 255]);
        // Exact parity between software and ANGLE D3D11 on padded 3x2 RGB8 upload.
        assert_eq!(gpu_rgb, sw_rgb);
    }
}

#[test]
fn angle_d3d11_60_frame_hidden_window_stability_and_timing() {
    let _angle_guard = lock_angle_test();
    if probe_angle().is_err() {
        eprintln!("ANGLE unavailable; skipping 60-frame hidden-HWND test");
        return;
    }

    let mut mem = GuestMemory::new();
    let tri = f32s_to_bytes(&[-1.0, -1.0, 1.0, -1.0, -1.0, 1.0]);
    mem.map(0x2_0000, tri.len(), Perms::READ, &tri).unwrap();
    mem.map(0x3_0000, 32 * 32 * 4, Perms::READ_WRITE, &[])
        .unwrap();

    let mut gl = GuestGlesContext::new();
    gl.try_enable_angle().unwrap();
    gl.create_hidden_window_surface(32, 32).unwrap();
    assert_eq!(gl.angle_window_is_hidden(), Some(true));
    setup_basic_program(&mut gl, &mut mem);
    let vbo = gl.upload_buffer(&mem, 0x2_0000, tri.len(), 8).unwrap();
    gl.bind_buffer(vbo).unwrap();
    gl.vertex_attrib_pointer(0, 2, 8, 0).unwrap();
    gl.enable_vertex_attrib_array(0, true).unwrap();

    let mut fb = vec![0u8; 32 * 32 * 4];
    // Diagnostic A: measure draw_only (no swap/readback), swap_interval(0) vs swap_interval(1).
    let t_draw = std::time::Instant::now();
    for frame in 0..60u32 {
        let r = frame as f32 / 59.0;
        gl.clear_color(0.0, 0.0, 0.0, 1.0);
        gl.clear().unwrap();
        gl.set_uniform_4f("u_color", [r, 1.0 - r, 0.0, 1.0])
            .unwrap();
        gl.draw_arrays(DrawMode::Triangles, 0, 3).unwrap();
    }
    let draw_only_ms = t_draw.elapsed().as_secs_f64() * 1000.0;

    // Diagnostic B: 60 frames with eglSwapInterval(0) (non-vsync) + swap + readback on 0/30/59.
    gl.egl_swap_interval(0).unwrap();
    let start_no_vsync = std::time::Instant::now();
    for frame in 0..60u32 {
        let r = frame as f32 / 59.0;
        let g = 1.0 - r;
        let b = (frame % 2) as f32;
        gl.clear_color(0.0, 0.0, 0.0, 1.0);
        gl.clear().unwrap();
        gl.set_uniform_4f("u_color", [r, g, b, 1.0]).unwrap();
        gl.draw_arrays(DrawMode::Triangles, 0, 3).unwrap();
        if matches!(frame, 0 | 30 | 59) {
            gl.read_pixels_rgba8(&mut mem, 0x3_0000, 32, 32).unwrap();
            mem.read(0x3_0000, &mut fb).unwrap();
            let got = pixel_at(&fb, 32, 4, 4);
            let want = [
                (r * 255.0).round() as u8,
                (g * 255.0).round() as u8,
                (b * 255.0).round() as u8,
                255,
            ];
            for c in 0..4 {
                assert!(
                    (i32::from(got[c]) - i32::from(want[c])).abs() <= 1,
                    "frame {frame} ch={c}: got={got:?} want={want:?}"
                );
            }
            assert_eq!(pixel_at(&fb, 32, 28, 28), [0, 0, 0, 255]);
        }
        gl.angle_swap_buffers().unwrap();
    }
    let no_vsync_ms = start_no_vsync.elapsed().as_secs_f64() * 1000.0;

    // Diagnostic C: 10 frames with eglSwapInterval(1) (default vsync) to confirm hidden-HWND stall.
    gl.egl_swap_interval(1).unwrap();
    let start_vsync = std::time::Instant::now();
    for _ in 0..10u32 {
        gl.clear_color(0.0, 0.0, 0.0, 1.0);
        gl.clear().unwrap();
        gl.draw_arrays(DrawMode::Triangles, 0, 3).unwrap();
        gl.angle_swap_buffers().unwrap();
    }
    let vsync_10_ms = start_vsync.elapsed().as_secs_f64() * 1000.0;
    gl.egl_swap_interval(0).unwrap();

    eprintln!(
        "ANGLE D3D11 hidden-HWND 32x32 synthetic timing [NOT Chrome/Roblox FPS]: draw_only={draw_only_ms:.2} ms ({:.3} ms/f) | swap_interval(0)+swap+readback(0/30/59)={no_vsync_ms:.2} ms ({:.3} ms/f) | swap_interval(1)x10={vsync_10_ms:.2} ms ({:.3} ms/f)",
        draw_only_ms / 60.0,
        no_vsync_ms / 60.0,
        vsync_10_ms / 10.0,
    );
    assert_eq!(gl.angle_window_is_hidden(), Some(true));
}

fn run_cull_scene(gl: &mut GuestGlesContext, mem: &mut GuestMemory) -> Vec<Vec<u8>> {
    gl.create_surface(16, 16).unwrap();
    let vs = b"#version 300 es\nlayout(location=0) in vec2 a_pos;\nvoid main(){gl_Position=vec4(a_pos,0.0,1.0);}\n";
    let fs = b"#version 300 es\nprecision mediump float;\nuniform vec4 u_color;\nout vec4 o_col;\nvoid main(){o_col=u_color;}\n";
    // CCW triangle in bottom-left; CW triangle covering top-right.
    let tris = f32s_to_bytes(&[
        -1.0, -1.0, 1.0, -1.0, -1.0, 1.0, // CCW (0..3)
        1.0, 1.0, 1.0, -1.0, -1.0, 1.0, // CW (3..6)
    ]);
    mem.map(0x1_0000, vs.len(), Perms::READ, vs).unwrap();
    mem.map(0x1_1000, fs.len(), Perms::READ, fs).unwrap();
    mem.map(0x2_0000, tris.len(), Perms::READ, &tris).unwrap();
    mem.map(0x3_0000, 16 * 16 * 4, Perms::READ_WRITE, &[])
        .unwrap();

    let vs_id = gl
        .compile_shader(mem, ShaderKind::Vertex, 0x1_0000, vs.len())
        .unwrap();
    let fs_id = gl
        .compile_shader(mem, ShaderKind::Fragment, 0x1_1000, fs.len())
        .unwrap();
    let prog = gl.create_program(vs_id, fs_id).unwrap();
    gl.use_program(prog).unwrap();
    let vbo = gl.upload_buffer(mem, 0x2_0000, tris.len(), 8).unwrap();
    gl.bind_buffer(vbo).unwrap();
    gl.vertex_attrib_pointer(0, 2, 8, 0).unwrap();
    gl.enable_vertex_attrib_array(0, true).unwrap();
    gl.set_cull_face_enabled(true);

    let mut out = Vec::new();
    for (ff, cm) in [
        (FrontFace::Ccw, CullMode::Back),
        (FrontFace::Ccw, CullMode::Front),
        (FrontFace::Cw, CullMode::Back),
        (FrontFace::Ccw, CullMode::FrontAndBack),
    ] {
        gl.front_face(ff);
        gl.cull_face(cm);
        gl.clear_color(0.0, 0.0, 0.0, 1.0);
        gl.clear().unwrap();
        gl.set_uniform_4f("u_color", [1.0, 0.0, 0.0, 1.0]).unwrap();
        gl.draw_arrays(DrawMode::Triangles, 0, 3).unwrap();
        gl.set_uniform_4f("u_color", [0.0, 0.0, 1.0, 1.0]).unwrap();
        gl.draw_arrays(DrawMode::Triangles, 3, 3).unwrap();
        let mut fb = vec![0u8; 16 * 16 * 4];
        gl.read_pixels_rgba8(mem, 0x3_0000, 16, 16).unwrap();
        mem.read(0x3_0000, &mut fb).unwrap();
        out.push(fb);
    }
    out
}

#[test]
fn cull_face_and_front_face_parity_software_and_angle() {
    let _angle_guard = lock_angle_test();
    let mut sw_mem = GuestMemory::new();
    let mut sw = GuestGlesContext::new();
    let sw_frames = run_cull_scene(&mut sw, &mut sw_mem);
    // (CCW, Back): red BL kept, blue TR culled.
    assert_eq!(pixel_at(&sw_frames[0], 16, 2, 2), [255, 0, 0, 255]);
    assert_eq!(pixel_at(&sw_frames[0], 16, 13, 13), [0, 0, 0, 255]);
    // (CCW, Front): red BL culled, blue TR kept.
    assert_eq!(pixel_at(&sw_frames[1], 16, 2, 2), [0, 0, 0, 255]);
    assert_eq!(pixel_at(&sw_frames[1], 16, 13, 13), [0, 0, 255, 255]);
    // (CW, Back): red BL culled, blue TR kept.
    assert_eq!(pixel_at(&sw_frames[2], 16, 2, 2), [0, 0, 0, 255]);
    assert_eq!(pixel_at(&sw_frames[2], 16, 13, 13), [0, 0, 255, 255]);
    // (CCW, FrontAndBack): both culled.
    assert_eq!(pixel_at(&sw_frames[3], 16, 2, 2), [0, 0, 0, 255]);
    assert_eq!(pixel_at(&sw_frames[3], 16, 13, 13), [0, 0, 0, 255]);
    assert_eq!(sw.draw_stats().primitives_culled, 5);

    if probe_angle().is_ok() {
        let mut gpu_mem = GuestMemory::new();
        let mut gpu = GuestGlesContext::new();
        gpu.try_enable_angle().unwrap();
        let gpu_frames = run_cull_scene(&mut gpu, &mut gpu_mem);
        assert_eq!(gpu_frames, sw_frames);
    }
}

#[test]
fn blend_func_separate_parity_software_and_angle() {
    let _angle_guard = lock_angle_test();
    let run = |gl: &mut GuestGlesContext, mem: &mut GuestMemory| -> Vec<u8> {
        gl.create_surface(8, 8).unwrap();
        setup_basic_program(gl, mem);
        let quad = f32s_to_bytes(&[-1.0, -1.0, 1.0, -1.0, 1.0, 1.0, -1.0, 1.0]);
        let idx = u16s_to_bytes(&[0, 1, 2, 0, 2, 3]);
        mem.map(0x2_0000, quad.len(), Perms::READ, &quad).unwrap();
        mem.map(0x2_1000, idx.len(), Perms::READ, &idx).unwrap();
        mem.map(0x3_0000, 8 * 8 * 4, Perms::READ_WRITE, &[])
            .unwrap();
        let vbo = gl.upload_buffer(mem, 0x2_0000, quad.len(), 8).unwrap();
        let ibo = gl
            .upload_index_buffer(mem, 0x2_1000, idx.len(), IndexType::UnsignedShort)
            .unwrap();
        gl.bind_buffer(vbo).unwrap();
        gl.vertex_attrib_pointer(0, 2, 8, 0).unwrap();
        gl.enable_vertex_attrib_array(0, true).unwrap();
        gl.bind_buffer_target(BufferTarget::ElementArrayBuffer, Some(ibo))
            .unwrap();

        gl.clear_color(0.0, 0.0, 1.0, 0.2);
        gl.clear().unwrap();
        gl.set_blend_enabled(true);
        gl.blend_func_separate(
            BlendFactor::SrcAlpha,
            BlendFactor::OneMinusSrcAlpha,
            BlendFactor::One,
            BlendFactor::One,
        );
        gl.set_uniform_4f("u_color", [1.0, 0.0, 0.0, 0.5]).unwrap();
        gl.draw_elements(DrawMode::Triangles, 6, IndexType::UnsignedShort, 0)
            .unwrap();
        let mut fb = vec![0u8; 8 * 8 * 4];
        gl.read_pixels_rgba8(mem, 0x3_0000, 8, 8).unwrap();
        mem.read(0x3_0000, &mut fb).unwrap();
        fb
    };

    let mut sw_mem = GuestMemory::new();
    let mut sw = GuestGlesContext::new();
    let sw_fb = run(&mut sw, &mut sw_mem);
    assert_eq!(pixel_at(&sw_fb, 8, 4, 4), [128, 0, 128, 179]);

    if probe_angle().is_ok() {
        let mut gpu_mem = GuestMemory::new();
        let mut gpu = GuestGlesContext::new();
        gpu.try_enable_angle().unwrap();
        let gpu_fb = run(&mut gpu, &mut gpu_mem);
        for y in 0..8 {
            for x in 0..8 {
                let s = pixel_at(&sw_fb, 8, x, y);
                let g = pixel_at(&gpu_fb, 8, x, y);
                for c in 0..4 {
                    assert!(
                        (i32::from(s[c]) - i32::from(g[c])).abs() <= 1,
                        "blend_separate mismatch at ({x},{y}) ch={c}: sw={s:?} gpu={g:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn instanced_draw_arrays_and_elements_parity_software_and_angle() {
    let _angle_guard = lock_angle_test();
    let vs = b"#version 300 es\nlayout(location=0) in vec2 a_pos;\nlayout(location=2) in vec4 a_col;\nlayout(location=3) in vec2 a_off;\nout vec4 v_col;\nvoid main(){gl_Position=vec4(a_pos+a_off,0.0,1.0);v_col=a_col;}\n";
    let fs = b"#version 300 es\nprecision mediump float;\nin vec4 v_col;\nout vec4 o_col;\nvoid main(){o_col=v_col;}\n";

    // Unit square [0..0.5, 0..0.5] instanced into 4 quadrants via location 3 (divisor=1).
    let quad = f32s_to_bytes(&[0.0, 0.0, 0.5, 0.0, 0.5, 0.5, 0.0, 0.5]);
    let idx = u16s_to_bytes(&[0, 1, 2, 0, 2, 3]);
    let offsets = f32s_to_bytes(&[
        -0.75, -0.75, // BL
        0.25, -0.75, // BR
        -0.75, 0.25, // TL
        0.25, 0.25, // TR
    ]);
    let colors = f32s_to_bytes(&[
        1.0, 0.0, 0.0, 1.0, // BL red
        0.0, 1.0, 0.0, 1.0, // BR green
        0.0, 0.0, 1.0, 1.0, // TL blue
        1.0, 1.0, 0.0, 1.0, // TR yellow
    ]);

    let run = |gl: &mut GuestGlesContext, mem: &mut GuestMemory| -> (Vec<u8>, Vec<u8>) {
        mem.map(0x1_0000, vs.len(), Perms::READ, vs).unwrap();
        mem.map(0x1_1000, fs.len(), Perms::READ, fs).unwrap();
        mem.map(0x2_0000, quad.len(), Perms::READ, &quad).unwrap();
        mem.map(0x2_1000, idx.len(), Perms::READ, &idx).unwrap();
        mem.map(0x2_2000, offsets.len(), Perms::READ, &offsets)
            .unwrap();
        mem.map(0x2_3000, colors.len(), Perms::READ, &colors)
            .unwrap();
        mem.map(0x3_0000, 16 * 16 * 4, Perms::READ_WRITE, &[])
            .unwrap();

        gl.create_surface(16, 16).unwrap();
        let vs_id = gl
            .compile_shader(mem, ShaderKind::Vertex, 0x1_0000, vs.len())
            .unwrap();
        let fs_id = gl
            .compile_shader(mem, ShaderKind::Fragment, 0x1_1000, fs.len())
            .unwrap();
        let prog = gl.create_program(vs_id, fs_id).unwrap();
        gl.use_program(prog).unwrap();

        let vbo_pos = gl.upload_buffer(mem, 0x2_0000, quad.len(), 8).unwrap();
        let ibo = gl
            .upload_index_buffer(mem, 0x2_1000, idx.len(), IndexType::UnsignedShort)
            .unwrap();
        let vbo_off = gl.upload_buffer(mem, 0x2_2000, offsets.len(), 8).unwrap();
        let vbo_col = gl.upload_buffer(mem, 0x2_3000, colors.len(), 16).unwrap();

        gl.bind_buffer(vbo_pos).unwrap();
        gl.vertex_attrib_pointer(0, 2, 8, 0).unwrap();
        gl.enable_vertex_attrib_array(0, true).unwrap();

        gl.bind_buffer(vbo_col).unwrap();
        gl.vertex_attrib_pointer(2, 4, 16, 0).unwrap();
        gl.enable_vertex_attrib_array(2, true).unwrap();
        gl.vertex_attrib_divisor(2, 1).unwrap();

        gl.bind_buffer(vbo_off).unwrap();
        gl.vertex_attrib_pointer(3, 2, 8, 0).unwrap();
        gl.enable_vertex_attrib_array(3, true).unwrap();
        gl.vertex_attrib_divisor(3, 1).unwrap();

        // Negative control: instance_count == 0 must fail closed.
        assert!(matches!(
            gl.draw_arrays_instanced(DrawMode::TriangleFan, 0, 4, 0),
            Err(GlesError::InvalidDrawRange { .. })
        ));

        gl.clear_color(0.0, 0.0, 0.0, 1.0);
        gl.clear().unwrap();
        gl.draw_arrays_instanced(DrawMode::TriangleFan, 0, 4, 4)
            .unwrap();
        let mut arr_fb = vec![0u8; 16 * 16 * 4];
        gl.read_pixels_rgba8(mem, 0x3_0000, 16, 16).unwrap();
        mem.read(0x3_0000, &mut arr_fb).unwrap();

        gl.clear().unwrap();
        gl.bind_buffer_target(BufferTarget::ElementArrayBuffer, Some(ibo))
            .unwrap();
        gl.draw_elements_instanced(DrawMode::Triangles, 6, IndexType::UnsignedShort, 0, 4)
            .unwrap();
        let mut elem_fb = vec![0u8; 16 * 16 * 4];
        gl.read_pixels_rgba8(mem, 0x3_0000, 16, 16).unwrap();
        mem.read(0x3_0000, &mut elem_fb).unwrap();
        (arr_fb, elem_fb)
    };

    let mut sw_mem = GuestMemory::new();
    let mut sw = GuestGlesContext::new();
    let (sw_arr, sw_elem) = run(&mut sw, &mut sw_mem);
    assert_eq!(sw_arr, sw_elem);
    assert_eq!(pixel_at(&sw_arr, 16, 4, 4), [255, 0, 0, 255]); // BL red
    assert_eq!(pixel_at(&sw_arr, 16, 12, 4), [0, 255, 0, 255]); // BR green
    assert_eq!(pixel_at(&sw_arr, 16, 4, 12), [0, 0, 255, 255]); // TL blue
    assert_eq!(pixel_at(&sw_arr, 16, 12, 12), [255, 255, 0, 255]); // TR yellow
    assert_eq!(pixel_at(&sw_arr, 16, 8, 8), [0, 0, 0, 255]); // center gap

    if probe_angle().is_ok() {
        let mut gpu_mem = GuestMemory::new();
        let mut gpu = GuestGlesContext::new();
        gpu.try_enable_angle().unwrap();
        let (gpu_arr, gpu_elem) = run(&mut gpu, &mut gpu_mem);
        assert_eq!(gpu_arr, gpu_elem);
        assert_eq!(gpu_arr, sw_arr);
    }
}

#[test]
fn tex_r8_rg8_unpack_alignment_and_buffer_sub_data_parity() {
    let _angle_guard = lock_angle_test();
    let vs = b"#version 300 es\nlayout(location=0) in vec2 a_pos;\nlayout(location=1) in vec2 a_uv;\nlayout(location=2) in vec4 a_col;\nout vec2 v_uv;\nout vec4 v_col;\nvoid main(){gl_Position=vec4(a_pos,0.0,1.0);v_uv=a_uv;v_col=a_col;}\n";
    let fs_tex = b"#version 300 es\nprecision mediump float;\nuniform sampler2D u_tex;\nin vec2 v_uv;\nout vec4 o_col;\nvoid main(){o_col=texture(u_tex,v_uv);}\n";
    let fs_col = b"#version 300 es\nprecision mediump float;\nin vec4 v_col;\nout vec4 o_col;\nvoid main(){o_col=v_col;}\n";

    // Fullscreen quad: pos(vec2) + uv(vec2) + col(vec4) = stride 32.
    let quad = f32s_to_bytes(&[
        -1.0, -1.0, 0.0, 0.0, 1.0, 0.0, 0.0, 1.0, // v0 BL
        1.0, -1.0, 1.0, 0.0, 1.0, 0.0, 0.0, 1.0, // v1 BR
        1.0, 1.0, 1.0, 1.0, 1.0, 0.0, 0.0, 1.0, // v2 TR
        -1.0, 1.0, 0.0, 1.0, 1.0, 0.0, 0.0, 1.0, // v3 TL
    ]);
    let idx = u16s_to_bytes(&[0, 1, 2, 0, 2, 3]);
    // Patch color of v0..v3 to green via buffer_sub_data (16 bytes at offset 16, 48, 80, 112).
    let green = f32s_to_bytes(&[0.0, 1.0, 0.0, 1.0]);
    // Patch IBO second triangle to duplicate first triangle (only BL-BR-TR half green).
    let ibo_patch = u16s_to_bytes(&[0, 1, 2]);
    // 3x2 R8 with UNPACK_ALIGNMENT = 4: row stride = 4 (3 data + 1 pad).
    let r8_padded: [u8; 7] = [
        40, 120, 240, 0xee, // row 0 + pad
        80, 160, 200, // row 1
    ];
    // 3x2 RG8 with UNPACK_ALIGNMENT = 4: row stride = 8 (6 data + 2 pad).
    let rg8_padded: [u8; 14] = [
        255, 10, 100, 120, 10, 255, 0xaa, 0xbb, // row 0 + pad
        50, 200, 200, 50, 128, 128, // row 1
    ];

    let run = |gl: &mut GuestGlesContext, mem: &mut GuestMemory| -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        mem.map(0x1_0000, vs.len(), Perms::READ, vs).unwrap();
        mem.map(0x1_1000, fs_tex.len(), Perms::READ, fs_tex)
            .unwrap();
        mem.map(0x1_2000, fs_col.len(), Perms::READ, fs_col)
            .unwrap();
        mem.map(0x2_0000, quad.len(), Perms::READ, &quad).unwrap();
        mem.map(0x2_1000, idx.len(), Perms::READ, &idx).unwrap();
        mem.map(0x2_2000, r8_padded.len(), Perms::READ, &r8_padded)
            .unwrap();
        mem.map(0x2_3000, rg8_padded.len(), Perms::READ, &rg8_padded)
            .unwrap();
        mem.map(0x2_4000, green.len(), Perms::READ, &green).unwrap();
        mem.map(0x2_5000, ibo_patch.len(), Perms::READ, &ibo_patch)
            .unwrap();
        mem.map(0x3_0000, 6 * 4 * 4, Perms::READ_WRITE, &[])
            .unwrap();

        gl.create_surface(6, 4).unwrap();
        let vs_id = gl
            .compile_shader(mem, ShaderKind::Vertex, 0x1_0000, vs.len())
            .unwrap();
        let fs_t = gl
            .compile_shader(mem, ShaderKind::Fragment, 0x1_1000, fs_tex.len())
            .unwrap();
        let fs_c = gl
            .compile_shader(mem, ShaderKind::Fragment, 0x1_2000, fs_col.len())
            .unwrap();
        let prog_tex = gl.create_program(vs_id, fs_t).unwrap();
        let prog_col = gl.create_program(vs_id, fs_c).unwrap();

        let vbo = gl.upload_buffer(mem, 0x2_0000, quad.len(), 32).unwrap();
        let ibo = gl
            .upload_index_buffer(mem, 0x2_1000, idx.len(), IndexType::UnsignedShort)
            .unwrap();
        gl.bind_buffer(vbo).unwrap();
        gl.bind_buffer_target(BufferTarget::ElementArrayBuffer, Some(ibo))
            .unwrap();
        gl.vertex_attrib_pointer(0, 2, 32, 0).unwrap();
        gl.vertex_attrib_pointer(1, 2, 32, 8).unwrap();
        gl.vertex_attrib_pointer(2, 4, 32, 16).unwrap();
        gl.enable_vertex_attrib_array(0, true).unwrap();
        gl.enable_vertex_attrib_array(1, true).unwrap();
        gl.enable_vertex_attrib_array(2, false).unwrap();

        // 1. R8 upload with unpack alignment = 4 via GlesCommand.
        gl.use_program(prog_tex).unwrap();
        gl.pixel_store_unpack_alignment(4).unwrap();
        let GlesCommandResult::Handle(tex_r8) = gl
            .dispatch_command(
                mem,
                &GlesCommand::UploadTextureR8 {
                    addr: 0x2_2000,
                    width: 3,
                    height: 2,
                },
            )
            .unwrap()
        else {
            panic!("expected handle");
        };
        let nearest = TextureParams {
            min_filter: TextureFilter::Nearest,
            mag_filter: TextureFilter::Nearest,
            wrap_s: TextureWrap::ClampToEdge,
            wrap_t: TextureWrap::ClampToEdge,
        };
        gl.set_texture_params(tex_r8, nearest).unwrap();
        gl.set_active_texture(0).unwrap();
        gl.bind_texture(Some(tex_r8)).unwrap();
        gl.set_uniform_1i("u_tex", 0).unwrap();
        gl.draw_elements(DrawMode::Triangles, 6, IndexType::UnsignedShort, 0)
            .unwrap();
        let mut r8_fb = vec![0u8; 6 * 4 * 4];
        gl.read_pixels_rgba8(mem, 0x3_0000, 6, 4).unwrap();
        mem.read(0x3_0000, &mut r8_fb).unwrap();

        // 2. RG8 upload with unpack alignment = 4 via GlesCommand.
        let GlesCommandResult::Handle(tex_rg8) = gl
            .dispatch_command(
                mem,
                &GlesCommand::UploadTextureRg8 {
                    addr: 0x2_3000,
                    width: 3,
                    height: 2,
                },
            )
            .unwrap()
        else {
            panic!("expected handle");
        };
        gl.set_texture_params(tex_rg8, nearest).unwrap();
        gl.bind_texture(Some(tex_rg8)).unwrap();
        gl.draw_elements(DrawMode::Triangles, 6, IndexType::UnsignedShort, 0)
            .unwrap();
        let mut rg8_fb = vec![0u8; 6 * 4 * 4];
        gl.read_pixels_rgba8(mem, 0x3_0000, 6, 4).unwrap();
        mem.read(0x3_0000, &mut rg8_fb).unwrap();

        // 3. buffer_sub_data partial VBO (recolor to green) + IBO patch (only 1st tri) + OOB negative.
        assert!(matches!(
            gl.buffer_sub_data(mem, BufferTarget::ArrayBuffer, 120, 0x2_4000, 16),
            Err(GlesError::InvalidIndexRange { .. })
        ));
        for v_off in [16usize, 48, 80, 112] {
            gl.dispatch_command(
                mem,
                &GlesCommand::BufferSubData {
                    target: BufferTarget::ArrayBuffer,
                    offset: v_off,
                    addr: 0x2_4000,
                    byte_len: 16,
                },
            )
            .unwrap();
        }
        gl.buffer_sub_data(
            mem,
            BufferTarget::ElementArrayBuffer,
            6,
            0x2_5000,
            ibo_patch.len(),
        )
        .unwrap();
        gl.use_program(prog_col).unwrap();
        gl.bind_texture(None).unwrap();
        gl.enable_vertex_attrib_array(2, true).unwrap();
        gl.clear_color(0.0, 0.0, 0.0, 1.0);
        gl.clear().unwrap();
        gl.draw_elements(DrawMode::Triangles, 6, IndexType::UnsignedShort, 0)
            .unwrap();
        let mut sub_fb = vec![0u8; 6 * 4 * 4];
        gl.read_pixels_rgba8(mem, 0x3_0000, 6, 4).unwrap();
        mem.read(0x3_0000, &mut sub_fb).unwrap();

        (r8_fb, rg8_fb, sub_fb)
    };

    let mut sw_mem = GuestMemory::new();
    let mut sw = GuestGlesContext::new();
    let (sw_r8, sw_rg8, sw_sub) = run(&mut sw, &mut sw_mem);
    assert_eq!(pixel_at(&sw_r8, 6, 0, 0), [40, 0, 0, 255]);
    assert_eq!(pixel_at(&sw_r8, 6, 4, 0), [240, 0, 0, 255]);
    assert_eq!(pixel_at(&sw_r8, 6, 0, 2), [80, 0, 0, 255]);
    assert_eq!(pixel_at(&sw_r8, 6, 4, 2), [200, 0, 0, 255]);
    assert_eq!(pixel_at(&sw_rg8, 6, 0, 0), [255, 10, 0, 255]);
    assert_eq!(pixel_at(&sw_rg8, 6, 2, 2), [200, 50, 0, 255]);
    assert_eq!(pixel_at(&sw_sub, 6, 5, 0), [0, 255, 0, 255]); // BR inside tri 0
    assert_eq!(pixel_at(&sw_sub, 6, 0, 3), [0, 0, 0, 255]); // TL untouched

    if probe_angle().is_ok() {
        let mut gpu_mem = GuestMemory::new();
        let mut gpu = GuestGlesContext::new();
        gpu.try_enable_angle().unwrap();
        let (gpu_r8, gpu_rg8, gpu_sub) = run(&mut gpu, &mut gpu_mem);
        assert_eq!(gpu_r8, sw_r8);
        assert_eq!(gpu_rg8, sw_rg8);
        assert_eq!(gpu_sub, sw_sub);
    }
}

#[test]
fn generate_mipmap_and_blit_framebuffer_parity_software_and_angle() {
    let _angle_guard = lock_angle_test();
    // 8x8 checkerboard: half red (255,0,0,255), half blue (0,0,255,255) -> avg ~(128,0,128,255).
    let mut checker = Vec::with_capacity(8 * 8 * 4);
    for y in 0..8u32 {
        for x in 0..8u32 {
            if (x + y) % 2 == 0 {
                checker.extend_from_slice(&[255, 0, 0, 255]);
            } else {
                checker.extend_from_slice(&[0, 0, 255, 255]);
            }
        }
    }
    let zero_8x8 = vec![0u8; 8 * 8 * 4];
    let tri = f32s_to_bytes(&[-1.0, -1.0, 1.0, -1.0, -1.0, 1.0]);

    let run_blit = |gl: &mut GuestGlesContext, mem: &mut GuestMemory| -> (Vec<u8>, usize) {
        mem.map(0x2_0000, checker.len(), Perms::READ, &checker)
            .unwrap();
        mem.map(0x2_1000, zero_8x8.len(), Perms::READ, &zero_8x8)
            .unwrap();
        mem.map(0x2_2000, tri.len(), Perms::READ, &tri).unwrap();
        mem.map(0x3_0000, 16 * 16 * 4, Perms::READ_WRITE, &[])
            .unwrap();

        gl.create_surface(16, 16).unwrap();
        setup_basic_program(gl, mem);

        // 1. generate_mipmap on 8x8 checkerboard -> 4 levels (8x8, 4x4, 2x2, 1x1).
        let tex_mip = gl.upload_texture_rgba8(mem, 0x2_0000, 8, 8).unwrap();
        assert_eq!(gl.mipmap_levels(tex_mip).unwrap(), 1);
        gl.dispatch_command(mem, &GlesCommand::GenerateMipmap(tex_mip))
            .unwrap();
        let levels = gl.mipmap_levels(tex_mip).unwrap();
        assert_eq!(levels, 4);
        let (lw, lh, l3) = gl.read_mipmap_level_rgba8(tex_mip, 3).unwrap();
        assert_eq!((lw, lh), (1, 1));
        assert_eq!(l3, vec![128, 0, 128, 255]);

        // 2. Render red lower-left triangle on black inside 8x8 FBO.
        let fbo_tex = gl.upload_texture_rgba8(mem, 0x2_1000, 8, 8).unwrap();
        let fbo = gl.create_framebuffer().unwrap();
        gl.bind_framebuffer(Some(fbo)).unwrap();
        gl.framebuffer_texture_2d(Some(fbo_tex)).unwrap();
        gl.viewport(0, 0, 8, 8).unwrap();
        gl.clear_color(0.0, 0.0, 0.0, 1.0);
        gl.clear().unwrap();
        let vbo = gl.upload_buffer(mem, 0x2_2000, tri.len(), 8).unwrap();
        gl.bind_buffer(vbo).unwrap();
        gl.vertex_attrib_pointer(0, 2, 8, 0).unwrap();
        gl.enable_vertex_attrib_array(0, true).unwrap();
        gl.set_uniform_4f("u_color", [1.0, 0.0, 0.0, 1.0]).unwrap();
        gl.draw_arrays(DrawMode::Triangles, 0, 3).unwrap();

        // Negative control: self-blit (Read == Draw) must fail closed.
        assert_eq!(
            gl.blit_framebuffer(0, 0, 8, 8, 0, 0, 8, 8, TextureFilter::Nearest),
            Err(GlesError::FramebufferIncomplete(
                FramebufferStatus::IncompleteAttachment
            ))
        );

        // Clear default 16x16 framebuffer to blue.
        gl.bind_framebuffer(None).unwrap();
        gl.viewport(0, 0, 16, 16).unwrap();
        gl.clear_color(0.0, 0.0, 1.0, 1.0);
        gl.clear().unwrap();

        // Blit 8x8 FBO [0..8, 0..8] -> default FB [4..12, 4..12] via GlesCommand.
        gl.dispatch_command(
            mem,
            &GlesCommand::BindFramebufferTarget {
                target: FramebufferTarget::Read,
                framebuffer: Some(fbo),
            },
        )
        .unwrap();
        // Negative control: OOB source rect fails closed.
        assert!(matches!(
            gl.blit_framebuffer(0, 0, 9, 8, 4, 4, 12, 12, TextureFilter::Nearest),
            Err(GlesError::InvalidDimensions { .. })
        ));
        gl.dispatch_command(
            mem,
            &GlesCommand::BlitFramebuffer {
                src_x0: 0,
                src_y0: 0,
                src_x1: 8,
                src_y1: 8,
                dst_x0: 4,
                dst_y0: 4,
                dst_x1: 12,
                dst_y1: 12,
                filter: TextureFilter::Nearest,
            },
        )
        .unwrap();
        gl.bind_framebuffer_target(FramebufferTarget::Read, None)
            .unwrap();

        let mut fb = vec![0u8; 16 * 16 * 4];
        gl.read_pixels_rgba8(mem, 0x3_0000, 16, 16).unwrap();
        mem.read(0x3_0000, &mut fb).unwrap();
        (fb, levels)
    };

    let mut sw_mem = GuestMemory::new();
    let mut sw = GuestGlesContext::new();
    let (sw_fb, sw_levels) = run_blit(&mut sw, &mut sw_mem);
    assert_eq!(sw_levels, 4);
    assert_eq!(pixel_at(&sw_fb, 16, 0, 0), [0, 0, 255, 255]); // outside blit: blue
    assert_eq!(pixel_at(&sw_fb, 16, 5, 5), [255, 0, 0, 255]); // inside tri: red
    assert_eq!(pixel_at(&sw_fb, 16, 10, 10), [0, 0, 0, 255]); // inside blit, outside tri: black

    if probe_angle().is_ok() {
        let mut gpu_mem = GuestMemory::new();
        let mut gpu = GuestGlesContext::new();
        gpu.try_enable_angle().unwrap();
        let (gpu_fb, gpu_levels) = run_blit(&mut gpu, &mut gpu_mem);
        assert_eq!(gpu_levels, 4);
        assert_eq!(gpu_fb, sw_fb);
    }
}

fn assert_pixels_near(actual: &[u8], expected: &[u8], tol: u8, label: &str) {
    assert_eq!(actual.len(), expected.len(), "{label}: length mismatch");
    for (i, (a, e)) in actual.iter().zip(expected.iter()).enumerate() {
        assert!(
            a.abs_diff(*e) <= tol,
            "{label}: byte {i} (px {}, ch {}): actual={a}, expected={e} (tol={tol})",
            i / 4,
            i % 4
        );
    }
}

#[test]
fn sampler_clamp_repeat_nearest_linear_parity_software_and_angle() {
    let _angle_guard = lock_angle_test();
    let vs = b"#version 300 es\nlayout(location=0) in vec2 a_pos;\nlayout(location=1) in vec2 a_uv;\nout vec2 v_uv;\nvoid main() { v_uv = a_uv; gl_Position = vec4(a_pos, 0.0, 1.0); }\n";
    let fs = b"#version 300 es\nprecision mediump float;\nuniform sampler2D u_tex;\nin vec2 v_uv;\nout vec4 o_col;\nvoid main() { o_col = texture(u_tex, v_uv); }\n";
    // 2x1 RGBA8 texture: texel 0 = red, texel 1 = blue.
    let tex_2x1: [u8; 8] = [255, 0, 0, 255, 0, 0, 255, 255];
    // Full-screen quad over 8x4 viewport with off-grid U spanning [0.0, 2.0].
    let verts = f32s_to_bytes(&[
        -1.0, -1.0, 0.0, 0.0, 1.0, -1.0, 2.0, 0.0, 1.0, 1.0, 2.0, 1.0, -1.0, -1.0, 0.0, 0.0, 1.0,
        1.0, 2.0, 1.0, -1.0, 1.0, 0.0, 1.0,
    ]);
    let cases = [
        (
            "nearest_clamp",
            TextureFilter::Nearest,
            TextureWrap::ClampToEdge,
        ),
        (
            "nearest_repeat",
            TextureFilter::Nearest,
            TextureWrap::Repeat,
        ),
        (
            "linear_clamp",
            TextureFilter::Linear,
            TextureWrap::ClampToEdge,
        ),
        ("linear_repeat", TextureFilter::Linear, TextureWrap::Repeat),
    ];

    let run_all =
        |gl: &mut GuestGlesContext, mem: &mut GuestMemory| -> Vec<(&'static str, Vec<u8>)> {
            mem.map(0x1_0000, vs.len(), Perms::READ, vs).unwrap();
            mem.map(0x1_1000, fs.len(), Perms::READ, fs).unwrap();
            mem.map(0x2_0000, verts.len(), Perms::READ, &verts).unwrap();
            mem.map(0x2_1000, tex_2x1.len(), Perms::READ, &tex_2x1)
                .unwrap();
            mem.map(0x3_0000, 8 * 4 * 4, Perms::READ_WRITE, &[])
                .unwrap();

            gl.create_surface(8, 4).unwrap();
            let vs_id = gl
                .compile_shader(mem, ShaderKind::Vertex, 0x1_0000, vs.len())
                .unwrap();
            let fs_id = gl
                .compile_shader(mem, ShaderKind::Fragment, 0x1_1000, fs.len())
                .unwrap();
            let prog = gl.create_program(vs_id, fs_id).unwrap();
            gl.use_program(prog).unwrap();
            gl.set_uniform_1i("u_tex", 0).unwrap();

            let vbo = gl.upload_buffer(mem, 0x2_0000, verts.len(), 16).unwrap();
            gl.bind_buffer(vbo).unwrap();
            gl.vertex_attrib_pointer(0, 2, 16, 0).unwrap();
            gl.enable_vertex_attrib_array(0, true).unwrap();
            gl.vertex_attrib_pointer(1, 2, 16, 8).unwrap();
            gl.enable_vertex_attrib_array(1, true).unwrap();

            let tex = gl.upload_texture_rgba8(mem, 0x2_1000, 2, 1).unwrap();
            gl.set_active_texture(0).unwrap();
            gl.bind_texture(Some(tex)).unwrap();

            let mut out = Vec::new();
            for (name, filter, wrap) in cases {
                gl.set_texture_params(
                    tex,
                    TextureParams {
                        min_filter: filter,
                        mag_filter: filter,
                        wrap_s: wrap,
                        wrap_t: wrap,
                    },
                )
                .unwrap();
                gl.clear_color(0.0, 1.0, 0.0, 1.0);
                gl.clear().unwrap();
                gl.draw_arrays(DrawMode::Triangles, 0, 6).unwrap();
                let mut fb = vec![0u8; 8 * 4 * 4];
                gl.read_pixels_rgba8(mem, 0x3_0000, 8, 4).unwrap();
                mem.read(0x3_0000, &mut fb).unwrap();
                out.push((name, fb));
            }
            out
        };

    let mut sw_mem = GuestMemory::new();
    let mut sw = GuestGlesContext::new();
    let sw_results = run_all(&mut sw, &mut sw_mem);
    // Sanity checks on row y=0 across the 4 sampler modes:
    assert_eq!(pixel_at(&sw_results[0].1, 8, 4, 0), [0, 0, 255, 255]); // nearest_clamp u=1.125 -> blue
    assert_eq!(pixel_at(&sw_results[1].1, 8, 4, 0), [255, 0, 0, 255]); // nearest_repeat u=1.125 -> red
    assert_eq!(pixel_at(&sw_results[2].1, 8, 0, 0), [255, 0, 0, 255]); // linear_clamp u=0.125 -> pure red
    assert!(pixel_at(&sw_results[3].1, 8, 0, 0)[2] > 0); // linear_repeat u=0.125 wraps to blue

    if probe_angle().is_ok() {
        let mut gpu_mem = GuestMemory::new();
        let mut gpu = GuestGlesContext::new();
        gpu.try_enable_angle().unwrap();
        let gpu_results = run_all(&mut gpu, &mut gpu_mem);
        for ((sw_name, sw_fb), (_, gpu_fb)) in sw_results.iter().zip(gpu_results.iter()) {
            assert_pixels_near(gpu_fb, sw_fb, 2, sw_name);
        }
    }
}

#[test]
fn depth_range_and_polygon_offset_parity_software_and_angle() {
    let _angle_guard = lock_angle_test();
    let vs = b"#version 300 es\nlayout(location=0) in vec3 a_pos;\nvoid main() { gl_Position = vec4(a_pos, 1.0); }\n";
    let fs = b"#version 300 es\nprecision mediump float;\nuniform vec4 u_color;\nout vec4 o_col;\nvoid main() { o_col = u_color; }\n";
    let quad = |z: f32| {
        f32s_to_bytes(&[
            -1.0, -1.0, z, 1.0, -1.0, z, 1.0, 1.0, z, -1.0, -1.0, z, 1.0, 1.0, z, -1.0, 1.0, z,
        ])
    };
    let quad_z0 = quad(0.0);
    let tri_near_far = f32s_to_bytes(&[
        -1.0, -1.0, -1.0, 1.0, -1.0, -1.0, -1.0, 1.0, -1.0, 1.0, 1.0, 1.0, -1.0, 1.0, 1.0, 1.0,
        -1.0, 1.0,
    ]);

    let run = |gl: &mut GuestGlesContext, mem: &mut GuestMemory| -> (Vec<u8>, Vec<u8>, Vec<f32>) {
        // Negative controls for non-finite inputs.
        assert!(matches!(
            gl.depth_range_f(f32::NAN, 1.0),
            Err(GlesError::InvalidAttribSpec(_))
        ));
        assert!(matches!(
            gl.depth_range_f(0.0, f32::INFINITY),
            Err(GlesError::InvalidAttribSpec(_))
        ));
        assert!(matches!(
            gl.polygon_offset(f32::NAN, 0.0),
            Err(GlesError::InvalidAttribSpec(_))
        ));
        assert!(matches!(
            gl.polygon_offset(0.0, f32::NEG_INFINITY),
            Err(GlesError::InvalidAttribSpec(_))
        ));

        mem.map(0x1_0000, vs.len(), Perms::READ, vs).unwrap();
        mem.map(0x1_1000, fs.len(), Perms::READ, fs).unwrap();
        mem.map(0x2_0000, quad_z0.len(), Perms::READ, &quad_z0)
            .unwrap();
        mem.map(0x2_1000, tri_near_far.len(), Perms::READ, &tri_near_far)
            .unwrap();
        mem.map(0x3_0000, 8 * 8 * 4, Perms::READ_WRITE, &[])
            .unwrap();

        gl.create_surface(8, 8).unwrap();
        let vs_id = gl
            .compile_shader(mem, ShaderKind::Vertex, 0x1_0000, vs.len())
            .unwrap();
        let fs_id = gl
            .compile_shader(mem, ShaderKind::Fragment, 0x1_1000, fs.len())
            .unwrap();
        let prog = gl.create_program(vs_id, fs_id).unwrap();
        gl.use_program(prog).unwrap();

        let vbo_z0 = gl.upload_buffer(mem, 0x2_0000, quad_z0.len(), 12).unwrap();
        let vbo_nf = gl
            .upload_buffer(mem, 0x2_1000, tri_near_far.len(), 12)
            .unwrap();

        // Pass A: depth_range_f(0.25, 0.75) maps NDC [-1, 1] -> [0.25, 0.75].
        gl.set_depth_test(true);
        gl.set_depth_mask(true);
        gl.set_depth_func(DepthFunc::Always);
        gl.clear_color(0.0, 0.0, 0.0, 1.0);
        gl.clear_depth(1.0);
        gl.clear_mask(true, true).unwrap();
        gl.dispatch_command(
            mem,
            &GlesCommand::DepthRangeF {
                near: 0.25,
                far: 0.75,
            },
        )
        .unwrap();
        gl.bind_buffer(vbo_nf).unwrap();
        gl.vertex_attrib_pointer(0, 3, 12, 0).unwrap();
        gl.enable_vertex_attrib_array(0, true).unwrap();
        gl.set_uniform_4f("u_color", [0.0, 1.0, 0.0, 1.0]).unwrap();
        gl.draw_arrays(DrawMode::Triangles, 0, 6).unwrap();
        let depth_snap = gl.read_depth_f32(8, 8).unwrap();

        // Also test depth_range_f visibility with Less: z=0.0 in [0.6, 0.9] -> 0.75 (blue),
        // then z=0.0 in [0.25, 0.75] -> 0.50 (red) MUST pass Less and overwrite blue.
        gl.set_depth_func(DepthFunc::Less);
        gl.clear_depth(1.0);
        gl.clear_mask(true, true).unwrap();
        gl.bind_buffer(vbo_z0).unwrap();
        gl.vertex_attrib_pointer(0, 3, 12, 0).unwrap();
        gl.depth_range_f(0.6, 0.9).unwrap();
        gl.set_uniform_4f("u_color", [0.0, 0.0, 1.0, 1.0]).unwrap();
        gl.draw_arrays(DrawMode::Triangles, 0, 6).unwrap();
        gl.depth_range_f(0.25, 0.75).unwrap();
        gl.set_uniform_4f("u_color", [1.0, 0.0, 0.0, 1.0]).unwrap();
        gl.draw_arrays(DrawMode::Triangles, 0, 6).unwrap();
        let mut range_fb = vec![0u8; 8 * 8 * 4];
        gl.read_pixels_rgba8(mem, 0x3_0000, 8, 8).unwrap();
        mem.read(0x3_0000, &mut range_fb).unwrap();

        // Pass B: coplanar z=0.0 blue base vs red decal with polygon_offset.
        gl.depth_range_f(0.0, 1.0).unwrap();
        gl.set_polygon_offset_fill(false);
        gl.clear_color(0.0, 1.0, 0.0, 1.0);
        gl.clear_depth(1.0);
        gl.clear_mask(true, true).unwrap();
        gl.set_uniform_4f("u_color", [0.0, 0.0, 1.0, 1.0]).unwrap();
        gl.draw_arrays(DrawMode::Triangles, 0, 6).unwrap();
        // Without offset, equal z fails Less -> blue stays.
        gl.set_uniform_4f("u_color", [1.0, 0.0, 0.0, 1.0]).unwrap();
        gl.draw_arrays(DrawMode::Triangles, 0, 6).unwrap();
        let mut no_off_fb = vec![0u8; 8 * 8 * 4];
        gl.read_pixels_rgba8(mem, 0x3_0000, 8, 8).unwrap();
        mem.read(0x3_0000, &mut no_off_fb).unwrap();
        assert_eq!(pixel_at(&no_off_fb, 8, 4, 4), [0, 0, 255, 255]);

        // With negative offset via GlesCommand, red decal wins Less!
        gl.dispatch_command(mem, &GlesCommand::SetPolygonOffsetFill(true))
            .unwrap();
        gl.dispatch_command(
            mem,
            &GlesCommand::PolygonOffset {
                factor: 0.0,
                units: -4096.0,
            },
        )
        .unwrap();
        gl.set_uniform_4f("u_color", [1.0, 0.0, 0.0, 1.0]).unwrap();
        gl.draw_arrays(DrawMode::Triangles, 0, 6).unwrap();
        let mut off_fb = vec![0u8; 8 * 8 * 4];
        gl.read_pixels_rgba8(mem, 0x3_0000, 8, 8).unwrap();
        mem.read(0x3_0000, &mut off_fb).unwrap();
        (range_fb, off_fb, depth_snap)
    };

    let mut sw_mem = GuestMemory::new();
    let mut sw = GuestGlesContext::new();
    let (sw_range, sw_off, sw_depth) = run(&mut sw, &mut sw_mem);
    assert!((sw_depth[8 + 1] - 0.25).abs() < 1e-4);
    assert!((sw_depth[6 * 8 + 6] - 0.75).abs() < 1e-4);
    assert_eq!(pixel_at(&sw_range, 8, 4, 4), [255, 0, 0, 255]);
    assert_eq!(pixel_at(&sw_off, 8, 4, 4), [255, 0, 0, 255]);

    if probe_angle().is_ok() {
        let mut gpu_mem = GuestMemory::new();
        let mut gpu = GuestGlesContext::new();
        gpu.try_enable_angle().unwrap();
        let (gpu_range, gpu_off, _) = run(&mut gpu, &mut gpu_mem);
        assert_eq!(gpu_range, sw_range);
        assert_eq!(gpu_off, sw_off);
    }
}

#[test]
fn depth_texture_fbo_and_second_pass_sampling_software_and_angle() {
    let _angle_guard = lock_angle_test();
    let vs_depth = b"#version 300 es\nlayout(location=0) in vec3 a_pos;\nvoid main() { gl_Position = vec4(a_pos, 1.0); }\n";
    let fs_depth = b"#version 300 es\nprecision mediump float;\nout vec4 o_col;\nvoid main() { o_col = vec4(1.0); }\n";
    let vs_sample = b"#version 300 es\nlayout(location=0) in vec2 a_pos;\nlayout(location=1) in vec2 a_uv;\nout vec2 v_uv;\nvoid main() { v_uv = a_uv; gl_Position = vec4(a_pos, 0.0, 1.0); }\n";
    let fs_sample = b"#version 300 es\nprecision mediump float;\nuniform sampler2D u_tex;\nin vec2 v_uv;\nout vec4 o_col;\nvoid main() { float d = texture(u_tex, v_uv).r; o_col = vec4(d, 0.0, 0.0, 1.0); }\n";

    // Lower-left triangle at z = -0.5 (depth = 0.25).
    let tri_z = f32s_to_bytes(&[-1.0, -1.0, -0.5, 1.0, -1.0, -0.5, -1.0, 1.0, -0.5]);
    // Full-screen textured quad.
    let quad_uv = f32s_to_bytes(&[
        -1.0, -1.0, 0.0, 0.0, 1.0, -1.0, 1.0, 0.0, 1.0, 1.0, 1.0, 1.0, -1.0, -1.0, 0.0, 0.0, 1.0,
        1.0, 1.0, 1.0, -1.0, 1.0, 0.0, 1.0,
    ]);
    let color_dummy = vec![255u8; 8 * 8 * 4];

    let run = |gl: &mut GuestGlesContext, mem: &mut GuestMemory| -> (Vec<u8>, Vec<f32>) {
        mem.map(0x1_0000, vs_depth.len(), Perms::READ, vs_depth)
            .unwrap();
        mem.map(0x1_1000, fs_depth.len(), Perms::READ, fs_depth)
            .unwrap();
        mem.map(0x1_2000, vs_sample.len(), Perms::READ, vs_sample)
            .unwrap();
        mem.map(0x1_3000, fs_sample.len(), Perms::READ, fs_sample)
            .unwrap();
        mem.map(0x2_0000, tri_z.len(), Perms::READ, &tri_z).unwrap();
        mem.map(0x2_1000, quad_uv.len(), Perms::READ, &quad_uv)
            .unwrap();
        mem.map(0x2_2000, color_dummy.len(), Perms::READ, &color_dummy)
            .unwrap();
        mem.map(0x3_0000, 16 * 16 * 4, Perms::READ_WRITE, &[])
            .unwrap();

        gl.create_surface(16, 16).unwrap();
        let vs_d = gl
            .compile_shader(mem, ShaderKind::Vertex, 0x1_0000, vs_depth.len())
            .unwrap();
        let fs_d = gl
            .compile_shader(mem, ShaderKind::Fragment, 0x1_1000, fs_depth.len())
            .unwrap();
        let prog_d = gl.create_program(vs_d, fs_d).unwrap();
        let vs_s = gl
            .compile_shader(mem, ShaderKind::Vertex, 0x1_2000, vs_sample.len())
            .unwrap();
        let fs_s = gl
            .compile_shader(mem, ShaderKind::Fragment, 0x1_3000, fs_sample.len())
            .unwrap();
        let prog_s = gl.create_program(vs_s, fs_s).unwrap();

        let color_tex = gl.upload_texture_rgba8(mem, 0x2_2000, 8, 8).unwrap();
        let GlesCommandResult::Handle(depth_tex) = gl
            .dispatch_command(
                mem,
                &GlesCommand::UploadDepthTexture {
                    width: 8,
                    height: 8,
                    depth24: true,
                },
            )
            .unwrap()
        else {
            panic!("expected texture handle");
        };
        let depth16 = gl.tex_image_2d_depth16(4, 4).unwrap();
        let fbo = gl.create_framebuffer().unwrap();
        gl.bind_framebuffer(Some(fbo)).unwrap();

        // Negative controls: mismatched attachment types fail closed.
        assert_eq!(
            gl.framebuffer_texture_2d_attachment(FramebufferAttachment::Color0, Some(depth_tex)),
            Err(GlesError::FramebufferIncomplete(
                FramebufferStatus::IncompleteAttachment
            ))
        );
        assert_eq!(
            gl.framebuffer_texture_2d_attachment(FramebufferAttachment::Depth, Some(color_tex)),
            Err(GlesError::FramebufferIncomplete(
                FramebufferStatus::IncompleteAttachment
            ))
        );
        assert_eq!(
            gl.framebuffer_texture_2d_attachment(
                FramebufferAttachment::DepthStencil,
                Some(depth_tex)
            ),
            Err(GlesError::FramebufferIncomplete(
                FramebufferStatus::IncompleteAttachment
            ))
        );

        // Verify depth16 attachment is Complete, and deleting it makes FBO Incomplete.
        gl.framebuffer_texture_2d_attachment(FramebufferAttachment::Depth, Some(depth16))
            .unwrap();
        assert_eq!(
            gl.check_framebuffer_status().unwrap(),
            FramebufferStatus::Complete
        );
        gl.delete_texture(depth16).unwrap();
        assert_eq!(
            gl.check_framebuffer_status().unwrap(),
            FramebufferStatus::IncompleteAttachment
        );

        // Attach depth24 texture as depth-only FBO.
        gl.dispatch_command(
            mem,
            &GlesCommand::FramebufferTexture2dAttachment {
                attachment: FramebufferAttachment::Depth,
                texture: Some(depth_tex),
            },
        )
        .unwrap();
        assert_eq!(
            gl.check_framebuffer_status().unwrap(),
            FramebufferStatus::Complete
        );
        assert_eq!(gl.active_target_dimensions().unwrap(), (8, 8));
        // Negative control: read_pixels_rgba8 on depth-only FBO fails closed.
        assert_eq!(
            gl.read_pixels_rgba8(mem, 0x3_0000, 8, 8),
            Err(GlesError::FramebufferIncomplete(
                FramebufferStatus::IncompleteMissingAttachment
            ))
        );

        // Pass 1: depth-only render of lower-left triangle at z = -0.5 (depth = 0.25).
        let vbo_tri = gl.upload_buffer(mem, 0x2_0000, tri_z.len(), 12).unwrap();
        gl.use_program(prog_d).unwrap();
        gl.viewport(0, 0, 8, 8).unwrap();
        gl.set_depth_test(true);
        gl.set_depth_mask(true);
        gl.set_depth_func(DepthFunc::Less);
        gl.clear_depth(1.0);
        gl.clear_mask(false, true).unwrap();
        gl.bind_buffer(vbo_tri).unwrap();
        gl.vertex_attrib_pointer(0, 3, 12, 0).unwrap();
        gl.enable_vertex_attrib_array(0, true).unwrap();
        gl.enable_vertex_attrib_array(1, false).unwrap();

        // Negative control: feedback loop sampling the bound depth texture fails closed.
        gl.set_active_texture(0).unwrap();
        gl.bind_texture(Some(depth_tex)).unwrap();
        assert_eq!(
            gl.draw_arrays(DrawMode::Triangles, 0, 3),
            Err(GlesError::FramebufferIncomplete(
                FramebufferStatus::IncompleteAttachment
            ))
        );
        gl.bind_texture(None).unwrap();
        gl.draw_arrays(DrawMode::Triangles, 0, 3).unwrap();
        let depth_snap = gl.read_depth_f32(8, 8).unwrap();

        // Pass 2: sample depth texture into default 16x16 framebuffer.
        gl.bind_framebuffer(None).unwrap();
        gl.viewport(0, 0, 16, 16).unwrap();
        gl.set_depth_test(false);
        gl.clear_color(0.0, 0.0, 1.0, 1.0);
        gl.clear().unwrap();
        gl.use_program(prog_s).unwrap();
        gl.set_uniform_1i("u_tex", 0).unwrap();
        gl.set_active_texture(0).unwrap();
        gl.bind_texture(Some(depth_tex)).unwrap();
        let vbo_q = gl.upload_buffer(mem, 0x2_1000, quad_uv.len(), 16).unwrap();
        gl.bind_buffer(vbo_q).unwrap();
        gl.vertex_attrib_pointer(0, 2, 16, 0).unwrap();
        gl.enable_vertex_attrib_array(0, true).unwrap();
        gl.vertex_attrib_pointer(1, 2, 16, 8).unwrap();
        gl.enable_vertex_attrib_array(1, true).unwrap();
        gl.draw_arrays(DrawMode::Triangles, 0, 6).unwrap();

        let mut fb = vec![0u8; 16 * 16 * 4];
        gl.read_pixels_rgba8(mem, 0x3_0000, 16, 16).unwrap();
        mem.read(0x3_0000, &mut fb).unwrap();
        (fb, depth_snap)
    };

    let mut sw_mem = GuestMemory::new();
    let mut sw = GuestGlesContext::new();
    let (sw_fb, sw_depth) = run(&mut sw, &mut sw_mem);
    assert!((sw_depth[8 + 1] - 0.25).abs() < 1e-4);
    assert!((sw_depth[6 * 8 + 6] - 1.0).abs() < 1e-4);
    assert_eq!(pixel_at(&sw_fb, 16, 2, 2), [64, 0, 0, 255]); // 0.25 * 255 ~= 64
    assert_eq!(pixel_at(&sw_fb, 16, 13, 13), [255, 0, 0, 255]); // cleared depth 1.0

    if probe_angle().is_ok() {
        let mut gpu_mem = GuestMemory::new();
        let mut gpu = GuestGlesContext::new();
        gpu.try_enable_angle().unwrap();
        let (gpu_fb, _) = run(&mut gpu, &mut gpu_mem);
        assert_pixels_near(&gpu_fb, &sw_fb, 2, "depth_tex_pass2");
    }
}

fn mat4_translate(tx: f32, ty: f32, tz: f32) -> [f32; 16] {
    [
        1.0, 0.0, 0.0, 0.0, // col 0
        0.0, 1.0, 0.0, 0.0, // col 1
        0.0, 0.0, 1.0, 0.0, // col 2
        tx, ty, tz, 1.0, // col 3
    ]
}

#[test]
fn ubo_std140_bind_base_and_range_parity_software_and_angle() {
    let _angle_guard = lock_angle_test();
    let vs = b"#version 300 es\n\
        layout(location=0) in vec2 a_pos;\n\
        layout(std140) uniform DrawParams {\n\
            vec4 u_color;\n\
            mat4 u_mvp;\n\
        };\n\
        void main() { gl_Position = u_mvp * vec4(a_pos, 0.0, 1.0); }\n";
    let fs = b"#version 300 es\n\
        precision mediump float;\n\
        layout(std140) uniform DrawParams {\n\
            vec4 u_color;\n\
            mat4 u_mvp;\n\
        };\n\
        out vec4 o_col;\n\
        void main() { o_col = u_color; }\n";
    // Half-width quad spanning x in [-0.5, 0.5], y in [-1.0, 1.0].
    let quad = f32s_to_bytes(&[
        -0.5, -1.0, 0.5, -1.0, 0.5, 1.0, -0.5, -1.0, 0.5, 1.0, -0.5, 1.0,
    ]);

    let run = |gl: &mut GuestGlesContext, mem: &mut GuestMemory| -> (Vec<u8>, Vec<u8>) {
        mem.map(0x1_0000, vs.len(), Perms::READ, vs).unwrap();
        mem.map(0x1_1000, fs.len(), Perms::READ, fs).unwrap();
        mem.map(0x2_0000, quad.len(), Perms::READ, &quad).unwrap();
        mem.map(0x3_0000, 16 * 8 * 4, Perms::READ_WRITE, &[])
            .unwrap();

        gl.create_surface(16, 8).unwrap();
        let vs_id = gl
            .compile_shader(mem, ShaderKind::Vertex, 0x1_0000, vs.len())
            .unwrap();
        let fs_id = gl
            .compile_shader(mem, ShaderKind::Fragment, 0x1_1000, fs.len())
            .unwrap();
        let prog = gl.create_program(vs_id, fs_id).unwrap();
        gl.use_program(prog).unwrap();

        let vbo = gl.upload_buffer(mem, 0x2_0000, quad.len(), 8).unwrap();
        gl.bind_buffer(vbo).unwrap();
        gl.vertex_attrib_pointer(0, 2, 8, 0).unwrap();
        gl.enable_vertex_attrib_array(0, true).unwrap();

        let align = gl
            .get_integer_v(GlesCap::UniformBufferOffsetAlignment)
            .unwrap() as usize;
        assert!(align > 0 && align.is_power_of_two());

        // Pack slot 0 (green + translate -0.5) and slot 1 at `align` (blue + translate +0.5).
        let mut ubo_bytes = vec![0u8; align + 80];
        let mut slot0 = f32s_to_bytes(&[0.0, 1.0, 0.0, 1.0]);
        slot0.extend_from_slice(&f32s_to_bytes(&mat4_translate(-0.5, 0.0, 0.0)));
        let mut slot1 = f32s_to_bytes(&[0.0, 0.0, 1.0, 1.0]);
        slot1.extend_from_slice(&f32s_to_bytes(&mat4_translate(0.5, 0.0, 0.0)));
        ubo_bytes[..80].copy_from_slice(&slot0);
        ubo_bytes[align..align + 80].copy_from_slice(&slot1);
        mem.map(0x2_1000, ubo_bytes.len(), Perms::READ, &ubo_bytes)
            .unwrap();
        let ubo = gl
            .upload_uniform_buffer(mem, 0x2_1000, ubo_bytes.len())
            .unwrap();

        // Negative controls + sticky error check.
        assert_eq!(gl.get_error(), GL_NO_ERROR);
        assert!(
            gl.bind_buffer_base(BufferTarget::ArrayBuffer, 0, Some(vbo))
                .is_err()
        );
        assert!(
            gl.bind_buffer_base(BufferTarget::UniformBuffer, 99, Some(ubo))
                .is_err()
        );
        // Sticky error preserves the first error (GL_INVALID_ENUM), then clears.
        assert_eq!(gl.get_error(), GL_INVALID_ENUM);
        assert_eq!(gl.get_error(), GL_NO_ERROR);
        assert!(
            gl.bind_buffer_range(BufferTarget::UniformBuffer, 0, Some(ubo), align, 128)
                .is_err()
        );
        assert_eq!(gl.get_error(), GL_INVALID_VALUE);

        let GlesCommandResult::U32(missing) = gl
            .dispatch_command(
                mem,
                &GlesCommand::GetUniformBlockIndex {
                    program: prog,
                    name: "MissingBlock".to_owned(),
                },
            )
            .unwrap()
        else {
            panic!("expected U32");
        };
        assert_eq!(missing, GL_INVALID_INDEX);

        let GlesCommandResult::U32(blk) = gl
            .dispatch_command(
                mem,
                &GlesCommand::GetUniformBlockIndex {
                    program: prog,
                    name: "DrawParams".to_owned(),
                },
            )
            .unwrap()
        else {
            panic!("expected U32");
        };
        assert_ne!(blk, GL_INVALID_INDEX);

        gl.dispatch_command(
            mem,
            &GlesCommand::UniformBlockBinding {
                program: prog,
                block_index: blk,
                binding: 1,
            },
        )
        .unwrap();

        // Pass A: bind_buffer_base uses offset 0 (green on left half).
        gl.clear_color(0.0, 0.0, 0.0, 1.0);
        gl.clear().unwrap();
        gl.dispatch_command(
            mem,
            &GlesCommand::BindBufferBase {
                target: BufferTarget::UniformBuffer,
                index: 1,
                buffer: Some(ubo),
            },
        )
        .unwrap();
        gl.draw_arrays(DrawMode::Triangles, 0, 6).unwrap();
        let mut fb_base = vec![0u8; 16 * 8 * 4];
        gl.read_pixels_rgba8(mem, 0x3_0000, 16, 8).unwrap();
        mem.read(0x3_0000, &mut fb_base).unwrap();

        // Pass B: bind_buffer_range slot 0 (green left) and slot 1 at `align` (blue right).
        gl.clear().unwrap();
        gl.dispatch_command(
            mem,
            &GlesCommand::BindBufferRange {
                target: BufferTarget::UniformBuffer,
                index: 1,
                buffer: Some(ubo),
                offset: 0,
                size: 80,
            },
        )
        .unwrap();
        gl.draw_arrays(DrawMode::Triangles, 0, 6).unwrap();
        gl.dispatch_command(
            mem,
            &GlesCommand::BindBufferRange {
                target: BufferTarget::UniformBuffer,
                index: 1,
                buffer: Some(ubo),
                offset: align,
                size: 80,
            },
        )
        .unwrap();
        gl.draw_arrays(DrawMode::Triangles, 0, 6).unwrap();

        // Also verify live buffer_sub_data update on UniformBuffer turns right half red.
        let red = f32s_to_bytes(&[1.0, 0.0, 0.0, 1.0]);
        mem.map(0x2_2000, red.len(), Perms::READ, &red).unwrap();
        gl.bind_buffer_target(BufferTarget::UniformBuffer, Some(ubo))
            .unwrap();
        gl.buffer_sub_data(mem, BufferTarget::UniformBuffer, align, 0x2_2000, red.len())
            .unwrap();
        gl.draw_arrays(DrawMode::Triangles, 0, 6).unwrap();

        let mut fb_range = vec![0u8; 16 * 8 * 4];
        gl.read_pixels_rgba8(mem, 0x3_0000, 16, 8).unwrap();
        mem.read(0x3_0000, &mut fb_range).unwrap();
        (fb_base, fb_range)
    };

    let mut sw_mem = GuestMemory::new();
    let mut sw = GuestGlesContext::new();
    let (sw_base, sw_range) = run(&mut sw, &mut sw_mem);
    assert_eq!(pixel_at(&sw_base, 16, 3, 4), [0, 255, 0, 255]);
    assert_eq!(pixel_at(&sw_base, 16, 12, 4), [0, 0, 0, 255]);
    assert_eq!(pixel_at(&sw_range, 16, 3, 4), [0, 255, 0, 255]);
    assert_eq!(pixel_at(&sw_range, 16, 12, 4), [255, 0, 0, 255]);

    if probe_angle().is_ok() {
        let mut gpu_mem = GuestMemory::new();
        let mut gpu = GuestGlesContext::new();
        gpu.try_enable_angle().unwrap();
        let (gpu_base, gpu_range) = run(&mut gpu, &mut gpu_mem);
        assert_eq!(gpu_base, sw_base);
        assert_eq!(gpu_range, sw_range);
    }
}

#[test]
fn caps_strings_sticky_error_draw_buffers_and_clear_buffer_fv_parity() {
    let _angle_guard = lock_angle_test();
    let vs = b"#version 300 es\nlayout(location=0) in vec3 a_pos;\nvoid main() { gl_Position = vec4(a_pos, 1.0); }\n";
    let fs = b"#version 300 es\nprecision mediump float;\nuniform vec4 u_color;\nout vec4 o_col;\nvoid main() { o_col = u_color; }\n";
    let quad = |z: f32| {
        f32s_to_bytes(&[
            -1.0, -1.0, z, 1.0, -1.0, z, 1.0, 1.0, z, -1.0, -1.0, z, 1.0, 1.0, z, -1.0, 1.0, z,
        ])
    };
    let quad_far = quad(0.0); // depth = 0.5
    let quad_near = quad(-0.8); // depth = 0.1
    let zero_tex = vec![0u8; 8 * 8 * 4];

    let run = |gl: &mut GuestGlesContext, mem: &mut GuestMemory| -> (Vec<u8>, String) {
        mem.map(0x1_0000, vs.len(), Perms::READ, vs).unwrap();
        mem.map(0x1_1000, fs.len(), Perms::READ, fs).unwrap();
        mem.map(0x2_0000, quad_far.len(), Perms::READ, &quad_far)
            .unwrap();
        mem.map(0x2_1000, quad_near.len(), Perms::READ, &quad_near)
            .unwrap();
        mem.map(0x2_2000, zero_tex.len(), Perms::READ, &zero_tex)
            .unwrap();
        mem.map(0x3_0000, 8 * 8 * 4, Perms::READ_WRITE, &[])
            .unwrap();

        gl.create_surface(8, 8).unwrap();
        let vs_id = gl
            .compile_shader(mem, ShaderKind::Vertex, 0x1_0000, vs.len())
            .unwrap();
        let fs_id = gl
            .compile_shader(mem, ShaderKind::Fragment, 0x1_1000, fs.len())
            .unwrap();
        let prog = gl.create_program(vs_id, fs_id).unwrap();
        gl.use_program(prog).unwrap();

        for cap in [
            GlesCap::MaxTextureSize,
            GlesCap::MaxVertexAttribs,
            GlesCap::MaxUniformBufferBindings,
            GlesCap::UniformBufferOffsetAlignment,
        ] {
            let GlesCommandResult::I32(v) = gl
                .dispatch_command(mem, &GlesCommand::GetIntegerV(cap))
                .unwrap()
            else {
                panic!("expected I32");
            };
            assert!(v > 0, "cap {cap:?} must be positive");
        }
        let GlesCommandResult::Text(renderer) = gl
            .dispatch_command(mem, &GlesCommand::GetString(GlesStringName::Renderer))
            .unwrap()
        else {
            panic!("expected Text");
        };
        assert!(!renderer.is_empty());
        assert!(!gl.get_string(GlesStringName::Version).unwrap().is_empty());
        assert!(
            !gl.get_string(GlesStringName::ShadingLanguageVersion)
                .unwrap()
                .is_empty()
        );

        // Negative controls on default FB.
        assert!(gl.draw_buffers(&[]).is_err());
        assert_eq!(gl.get_error(), GL_INVALID_VALUE);
        assert!(gl.draw_buffers(&[GL_COLOR_ATTACHMENT0]).is_err());
        assert_eq!(
            gl.dispatch_command(mem, &GlesCommand::GetError).unwrap(),
            GlesCommandResult::U32(GL_INVALID_OPERATION)
        );
        assert!(
            gl.clear_buffer_fv(GL_COLOR, 1, &[0.0, 0.0, 0.0, 1.0])
                .is_err()
        );
        assert!(gl.clear_buffer_fv(GL_DEPTH, 0, &[f32::NAN]).is_err());
        let _ = gl.get_error();

        // Bind 8x8 color + depth24 FBO.
        let tex = gl.upload_texture_rgba8(mem, 0x2_2000, 8, 8).unwrap();
        let depth_rbo = gl.create_renderbuffer().unwrap();
        gl.bind_renderbuffer(Some(depth_rbo)).unwrap();
        gl.renderbuffer_storage(RenderbufferFormat::DepthComponent24, 8, 8)
            .unwrap();
        let fbo = gl.create_framebuffer().unwrap();
        gl.bind_framebuffer(Some(fbo)).unwrap();
        gl.framebuffer_texture_2d(Some(tex)).unwrap();
        gl.framebuffer_renderbuffer(FramebufferAttachment::Depth, Some(depth_rbo))
            .unwrap();
        assert_eq!(
            gl.check_framebuffer_status().unwrap(),
            FramebufferStatus::Complete
        );
        assert!(gl.draw_buffers(&[GL_BACK]).is_err());
        let _ = gl.get_error();

        // Clear color to green via clear_buffer_fv.
        gl.dispatch_command(mem, &GlesCommand::DrawBuffers(vec![GL_COLOR_ATTACHMENT0]))
            .unwrap();
        gl.dispatch_command(
            mem,
            &GlesCommand::ClearBufferFv {
                buffer: GL_COLOR,
                drawbuffer: 0,
                values: vec![0.0, 1.0, 0.0, 1.0],
            },
        )
        .unwrap();

        let vbo_far = gl.upload_buffer(mem, 0x2_0000, quad_far.len(), 12).unwrap();
        let vbo_near = gl
            .upload_buffer(mem, 0x2_1000, quad_near.len(), 12)
            .unwrap();
        gl.bind_buffer(vbo_far).unwrap();
        gl.vertex_attrib_pointer(0, 3, 12, 0).unwrap();
        gl.enable_vertex_attrib_array(0, true).unwrap();

        // Suppress color writes with GL_NONE -> clear & draw leave green untouched.
        gl.dispatch_command(mem, &GlesCommand::DrawBuffers(vec![GL_NONE]))
            .unwrap();
        gl.clear_buffer_fv(GL_COLOR, 0, &[1.0, 0.0, 0.0, 1.0])
            .unwrap();
        gl.set_uniform_4f("u_color", [1.0, 0.0, 0.0, 1.0]).unwrap();
        gl.draw_arrays(DrawMode::Triangles, 0, 6).unwrap();
        let mut suppressed_fb = vec![0u8; 8 * 8 * 4];
        gl.read_pixels_rgba8(mem, 0x3_0000, 8, 8).unwrap();
        mem.read(0x3_0000, &mut suppressed_fb).unwrap();
        assert_eq!(pixel_at(&suppressed_fb, 8, 4, 4), [0, 255, 0, 255]);

        // Re-enable color attachment, clear depth to 0.25 via clear_buffer_fv.
        gl.draw_buffers(&[GL_COLOR_ATTACHMENT0]).unwrap();
        gl.set_depth_test(true);
        gl.set_depth_mask(true);
        gl.set_depth_func(DepthFunc::Less);
        gl.dispatch_command(
            mem,
            &GlesCommand::ClearBufferFv {
                buffer: GL_DEPTH,
                drawbuffer: 0,
                values: vec![0.25],
            },
        )
        .unwrap();
        // z=0.0 (depth 0.5) > 0.25 -> rejected (still green).
        gl.draw_arrays(DrawMode::Triangles, 0, 6).unwrap();
        let mut rej_fb = vec![0u8; 8 * 8 * 4];
        gl.read_pixels_rgba8(mem, 0x3_0000, 8, 8).unwrap();
        mem.read(0x3_0000, &mut rej_fb).unwrap();
        assert_eq!(pixel_at(&rej_fb, 8, 4, 4), [0, 255, 0, 255]);

        // z=-0.8 (depth 0.1) < 0.25 -> accepted (red).
        gl.bind_buffer(vbo_near).unwrap();
        gl.vertex_attrib_pointer(0, 3, 12, 0).unwrap();
        gl.draw_arrays(DrawMode::Triangles, 0, 6).unwrap();
        let mut final_fb = vec![0u8; 8 * 8 * 4];
        gl.read_pixels_rgba8(mem, 0x3_0000, 8, 8).unwrap();
        mem.read(0x3_0000, &mut final_fb).unwrap();
        (final_fb, renderer)
    };

    let mut sw_mem = GuestMemory::new();
    let mut sw = GuestGlesContext::new();
    let (sw_fb, sw_renderer) = run(&mut sw, &mut sw_mem);
    assert!(sw_renderer.contains("software"));
    assert_eq!(pixel_at(&sw_fb, 8, 4, 4), [255, 0, 0, 255]);

    if probe_angle().is_ok() {
        let mut gpu_mem = GuestMemory::new();
        let mut gpu = GuestGlesContext::new();
        gpu.try_enable_angle().unwrap();
        let (gpu_fb, gpu_renderer) = run(&mut gpu, &mut gpu_mem);
        assert!(gpu_renderer.contains("ANGLE"));
        assert_eq!(gpu_fb, sw_fb);
    }
}

#[test]
fn pbo_pack_unpack_roundtrip_and_bounds_parity_software_and_angle() {
    let _angle_guard = lock_angle_test();
    let vs_solid = b"#version 300 es\nlayout(location=0) in vec2 a_pos;\nvoid main() { gl_Position = vec4(a_pos, 0.0, 1.0); }\n";
    let fs_solid = b"#version 300 es\nprecision mediump float;\nuniform vec4 u_color;\nout vec4 o_col;\nvoid main() { o_col = u_color; }\n";
    let vs_tex = b"#version 300 es\nlayout(location=0) in vec2 a_pos;\nlayout(location=1) in vec2 a_uv;\nout vec2 v_uv;\nvoid main() { v_uv = a_uv; gl_Position = vec4(a_pos, 0.0, 1.0); }\n";
    let fs_tex = b"#version 300 es\nprecision mediump float;\nuniform sampler2D u_tex;\nin vec2 v_uv;\nout vec4 o_col;\nvoid main() { o_col = texture(u_tex, v_uv); }\n";
    let tri = f32s_to_bytes(&[-1.0, -1.0, 1.0, -1.0, -1.0, 1.0]);
    let quad_uv = f32s_to_bytes(&[
        -1.0, -1.0, 0.0, 0.0, 1.0, -1.0, 1.0, 0.0, 1.0, 1.0, 1.0, 1.0, -1.0, -1.0, 0.0, 0.0, 1.0,
        1.0, 1.0, 1.0, -1.0, 1.0, 0.0, 1.0,
    ]);
    let pack_init = vec![0u8; 4 * 4 * 4 + 16];
    // 2x2 RGBA8 checkerboard at offset 8: [R, G; B, W].
    let mut unpack_init = vec![0u8; 8 + 16];
    unpack_init[8..24].copy_from_slice(&[
        255, 0, 0, 255, // (0,0) red
        0, 255, 0, 255, // (1,0) green
        0, 0, 255, 255, // (0,1) blue
        255, 255, 255, 255, // (1,1) white
    ]);

    let run = |gl: &mut GuestGlesContext, mem: &mut GuestMemory| -> (Vec<u8>, Vec<u8>) {
        mem.map(0x1_0000, vs_solid.len(), Perms::READ, vs_solid)
            .unwrap();
        mem.map(0x1_1000, fs_solid.len(), Perms::READ, fs_solid)
            .unwrap();
        mem.map(0x1_2000, vs_tex.len(), Perms::READ, vs_tex)
            .unwrap();
        mem.map(0x1_3000, fs_tex.len(), Perms::READ, fs_tex)
            .unwrap();
        mem.map(0x2_0000, tri.len(), Perms::READ, &tri).unwrap();
        mem.map(0x2_1000, quad_uv.len(), Perms::READ, &quad_uv)
            .unwrap();
        mem.map(0x2_2000, pack_init.len(), Perms::READ, &pack_init)
            .unwrap();
        mem.map(0x2_3000, unpack_init.len(), Perms::READ, &unpack_init)
            .unwrap();
        mem.map(0x3_0000, 4 * 4 * 4, Perms::READ_WRITE, &[])
            .unwrap();
        mem.map(0x3_1000, 4 * 4 * 4, Perms::READ_WRITE, &[])
            .unwrap();

        gl.create_surface(4, 4).unwrap();
        let vs_s = gl
            .compile_shader(mem, ShaderKind::Vertex, 0x1_0000, vs_solid.len())
            .unwrap();
        let fs_s = gl
            .compile_shader(mem, ShaderKind::Fragment, 0x1_1000, fs_solid.len())
            .unwrap();
        let prog_s = gl.create_program(vs_s, fs_s).unwrap();
        let vs_t = gl
            .compile_shader(mem, ShaderKind::Vertex, 0x1_2000, vs_tex.len())
            .unwrap();
        let fs_t = gl
            .compile_shader(mem, ShaderKind::Fragment, 0x1_3000, fs_tex.len())
            .unwrap();
        let prog_t = gl.create_program(vs_t, fs_t).unwrap();

        // Pass 1: render red lower-left triangle over blue clear.
        gl.use_program(prog_s).unwrap();
        let vbo_tri = gl.upload_buffer(mem, 0x2_0000, tri.len(), 8).unwrap();
        gl.bind_buffer(vbo_tri).unwrap();
        gl.vertex_attrib_pointer(0, 2, 8, 0).unwrap();
        gl.enable_vertex_attrib_array(0, true).unwrap();
        gl.clear_color(0.0, 0.0, 1.0, 1.0);
        gl.clear().unwrap();
        gl.set_uniform_4f("u_color", [1.0, 0.0, 0.0, 1.0]).unwrap();
        gl.draw_arrays(DrawMode::Triangles, 0, 3).unwrap();

        let mut direct_fb = vec![0u8; 4 * 4 * 4];
        gl.read_pixels_rgba8(mem, 0x3_0000, 4, 4).unwrap();
        mem.read(0x3_0000, &mut direct_fb).unwrap();

        // Negative control: pack without bound PBO.
        assert!(matches!(
            gl.read_pixels_to_pbo(4, 4, 0),
            Err(GlesError::NoBufferBound)
        ));
        let _ = gl.get_error();

        let pbo_pack = gl
            .upload_buffer_target(
                mem,
                BufferTarget::PixelPackBuffer,
                0x2_2000,
                pack_init.len(),
                1,
            )
            .unwrap();
        gl.bind_buffer_target(BufferTarget::PixelPackBuffer, Some(pbo_pack))
            .unwrap();
        // Negative control: OOB pack offset.
        assert!(matches!(
            gl.read_pixels_to_pbo(4, 4, 20),
            Err(GlesError::InvalidIndexRange { .. })
        ));
        let _ = gl.get_error();

        gl.dispatch_command(
            mem,
            &GlesCommand::ReadPixelsToPbo {
                width: 4,
                height: 4,
                offset: 16,
            },
        )
        .unwrap();
        gl.dispatch_command(
            mem,
            &GlesCommand::ReadBufferBytes {
                buffer: pbo_pack,
                offset: 16,
                dst_addr: 0x3_1000,
                byte_len: 4 * 4 * 4,
            },
        )
        .unwrap();
        let mut pbo_fb = vec![0u8; 4 * 4 * 4];
        mem.read(0x3_1000, &mut pbo_fb).unwrap();
        assert_eq!(pbo_fb, direct_fb);

        // Pass 2: unpack 2x2 texture from PixelUnpackBuffer at offset 8.
        assert!(matches!(
            gl.tex_image_2d_rgba8_from_pbo(2, 2, 0),
            Err(GlesError::NoBufferBound)
        ));
        let _ = gl.get_error();
        let pbo_unpack = gl
            .upload_buffer_target(
                mem,
                BufferTarget::PixelUnpackBuffer,
                0x2_3000,
                unpack_init.len(),
                1,
            )
            .unwrap();
        gl.bind_buffer_target(BufferTarget::PixelUnpackBuffer, Some(pbo_unpack))
            .unwrap();
        assert!(matches!(
            gl.tex_image_2d_rgba8_from_pbo(2, 2, 12),
            Err(GlesError::InvalidIndexRange { .. })
        ));
        let _ = gl.get_error();
        let GlesCommandResult::Handle(tex) = gl
            .dispatch_command(
                mem,
                &GlesCommand::TexImage2dRgba8FromPbo {
                    width: 2,
                    height: 2,
                    offset: 8,
                },
            )
            .unwrap()
        else {
            panic!("expected texture handle");
        };
        gl.set_texture_params(
            tex,
            TextureParams {
                min_filter: TextureFilter::Nearest,
                mag_filter: TextureFilter::Nearest,
                wrap_s: TextureWrap::ClampToEdge,
                wrap_t: TextureWrap::ClampToEdge,
            },
        )
        .unwrap();
        gl.bind_buffer_target(BufferTarget::PixelUnpackBuffer, None)
            .unwrap();
        gl.bind_buffer_target(BufferTarget::PixelPackBuffer, None)
            .unwrap();

        gl.use_program(prog_t).unwrap();
        gl.set_uniform_1i("u_tex", 0).unwrap();
        gl.set_active_texture(0).unwrap();
        gl.bind_texture(Some(tex)).unwrap();
        let vbo_q = gl.upload_buffer(mem, 0x2_1000, quad_uv.len(), 16).unwrap();
        gl.bind_buffer(vbo_q).unwrap();
        gl.vertex_attrib_pointer(0, 2, 16, 0).unwrap();
        gl.enable_vertex_attrib_array(0, true).unwrap();
        gl.vertex_attrib_pointer(1, 2, 16, 8).unwrap();
        gl.enable_vertex_attrib_array(1, true).unwrap();
        gl.clear_color(0.0, 0.0, 0.0, 1.0);
        gl.clear().unwrap();
        gl.draw_arrays(DrawMode::Triangles, 0, 6).unwrap();
        let mut unpack_fb = vec![0u8; 4 * 4 * 4];
        gl.read_pixels_rgba8(mem, 0x3_0000, 4, 4).unwrap();
        mem.read(0x3_0000, &mut unpack_fb).unwrap();
        (pbo_fb, unpack_fb)
    };

    let mut sw_mem = GuestMemory::new();
    let mut sw = GuestGlesContext::new();
    let (sw_pack, sw_unpack) = run(&mut sw, &mut sw_mem);
    assert_eq!(pixel_at(&sw_pack, 4, 0, 0), [255, 0, 0, 255]);
    assert_eq!(pixel_at(&sw_pack, 4, 3, 3), [0, 0, 255, 255]);
    assert_eq!(pixel_at(&sw_unpack, 4, 0, 0), [255, 0, 0, 255]);
    assert_eq!(pixel_at(&sw_unpack, 4, 3, 0), [0, 255, 0, 255]);
    assert_eq!(pixel_at(&sw_unpack, 4, 0, 3), [0, 0, 255, 255]);
    assert_eq!(pixel_at(&sw_unpack, 4, 3, 3), [255, 255, 255, 255]);

    if probe_angle().is_ok() {
        let mut gpu_mem = GuestMemory::new();
        let mut gpu = GuestGlesContext::new();
        gpu.try_enable_angle().unwrap();
        let (gpu_pack, gpu_unpack) = run(&mut gpu, &mut gpu_mem);
        assert_eq!(gpu_pack, sw_pack);
        assert_eq!(gpu_unpack, sw_unpack);
    }
}

#[test]
fn copy_buffer_sub_data_and_vector_uniforms_parity_software_and_angle() {
    let _angle_guard = lock_angle_test();
    let vs = b"#version 300 es\nlayout(location=0) in vec2 a_pos;\nvoid main() { gl_Position = vec4(a_pos, 0.0, 1.0); }\n";
    let fs = b"#version 300 es\nprecision mediump float;\n\
        uniform int u_i[2];\n\
        uniform vec2 u_v[2];\n\
        uniform ivec4 u_iv;\n\
        out vec4 o_col;\n\
        void main() { o_col = vec4(float(u_i[0] + u_i[1]) / 255.0, u_v[1].x, float(u_iv.z) / 255.0, 1.0); }\n";
    let src_bytes: Vec<u8> = (1u8..=16u8).collect();
    let dst_init = vec![0u8; 16];
    let quad = f32s_to_bytes(&[
        -1.0, -1.0, 1.0, -1.0, 1.0, 1.0, -1.0, -1.0, 1.0, 1.0, -1.0, 1.0,
    ]);

    let run = |gl: &mut GuestGlesContext, mem: &mut GuestMemory| -> (Vec<u8>, Vec<u8>) {
        mem.map(0x1_0000, vs.len(), Perms::READ, vs).unwrap();
        mem.map(0x1_1000, fs.len(), Perms::READ, fs).unwrap();
        mem.map(0x2_0000, src_bytes.len(), Perms::READ, &src_bytes)
            .unwrap();
        mem.map(0x2_1000, dst_init.len(), Perms::READ, &dst_init)
            .unwrap();
        mem.map(0x2_2000, quad.len(), Perms::READ, &quad).unwrap();
        mem.map(0x3_0000, 16, Perms::READ_WRITE, &[]).unwrap();
        mem.map(0x3_1000, 4 * 4 * 4, Perms::READ_WRITE, &[])
            .unwrap();

        gl.create_surface(4, 4).unwrap();
        let src_buf = gl.upload_buffer(mem, 0x2_0000, src_bytes.len(), 1).unwrap();
        let dst_buf = gl
            .upload_buffer_target(
                mem,
                BufferTarget::CopyWriteBuffer,
                0x2_1000,
                dst_init.len(),
                1,
            )
            .unwrap();

        // Negative control: overlapping intra-buffer copy fails closed with GL_INVALID_VALUE.
        gl.bind_buffer_target(BufferTarget::CopyReadBuffer, Some(src_buf))
            .unwrap();
        gl.bind_buffer_target(BufferTarget::CopyWriteBuffer, Some(src_buf))
            .unwrap();
        assert!(
            gl.copy_buffer_sub_data(
                BufferTarget::CopyReadBuffer,
                BufferTarget::CopyWriteBuffer,
                0,
                4,
                8
            )
            .is_err()
        );
        assert_eq!(gl.get_error(), GL_INVALID_VALUE);

        // Negative control: OOB size fails closed.
        assert!(
            gl.copy_buffer_sub_data(
                BufferTarget::CopyReadBuffer,
                BufferTarget::CopyWriteBuffer,
                0,
                0,
                32
            )
            .is_err()
        );
        let _ = gl.get_error();

        // Cross-buffer copy: src[4..12] -> dst[2..10].
        gl.bind_buffer_target(BufferTarget::CopyWriteBuffer, Some(dst_buf))
            .unwrap();
        gl.dispatch_command(
            mem,
            &GlesCommand::CopyBufferSubData {
                read_target: BufferTarget::CopyReadBuffer,
                write_target: BufferTarget::CopyWriteBuffer,
                read_offset: 4,
                write_offset: 2,
                size: 8,
            },
        )
        .unwrap();
        gl.dispatch_command(
            mem,
            &GlesCommand::ReadBufferBytes {
                buffer: dst_buf,
                offset: 0,
                dst_addr: 0x3_0000,
                byte_len: 16,
            },
        )
        .unwrap();
        let mut copied = vec![0u8; 16];
        mem.read(0x3_0000, &mut copied).unwrap();

        // Vector uniforms validation + live draw check.
        let vs_id = gl
            .compile_shader(mem, ShaderKind::Vertex, 0x1_0000, vs.len())
            .unwrap();
        let fs_id = gl
            .compile_shader(mem, ShaderKind::Fragment, 0x1_1000, fs.len())
            .unwrap();
        let prog = gl.create_program(vs_id, fs_id).unwrap();
        gl.use_program(prog).unwrap();

        assert!(gl.set_uniform_1iv("u_i", &[]).is_err());
        assert_eq!(gl.get_error(), GL_INVALID_VALUE);
        assert!(gl.set_uniform_2fv("u_v", &[1.0, 2.0, 3.0]).is_err());
        assert!(gl.set_uniform_2fv("u_v", &[f32::NAN, 0.0]).is_err());
        assert!(gl.set_uniform_4iv("u_iv", &[1, 2, 3]).is_err());
        let _ = gl.get_error();

        gl.dispatch_command(
            mem,
            &GlesCommand::SetUniform1iv {
                name: "u_i".to_owned(),
                values: vec![100, 100],
            },
        )
        .unwrap();
        gl.dispatch_command(
            mem,
            &GlesCommand::SetUniform2fv {
                name: "u_v".to_owned(),
                values: vec![0.0, 0.0, 0.5, 0.0],
            },
        )
        .unwrap();
        gl.dispatch_command(
            mem,
            &GlesCommand::SetUniform4iv {
                name: "u_iv".to_owned(),
                values: vec![0, 0, 64, 255],
            },
        )
        .unwrap();

        let vbo = gl.upload_buffer(mem, 0x2_2000, quad.len(), 8).unwrap();
        gl.bind_buffer(vbo).unwrap();
        gl.vertex_attrib_pointer(0, 2, 8, 0).unwrap();
        gl.enable_vertex_attrib_array(0, true).unwrap();
        gl.clear_color(0.0, 0.0, 0.0, 1.0);
        gl.clear().unwrap();
        gl.draw_arrays(DrawMode::Triangles, 0, 6).unwrap();
        let mut fb = vec![0u8; 4 * 4 * 4];
        gl.read_pixels_rgba8(mem, 0x3_1000, 4, 4).unwrap();
        mem.read(0x3_1000, &mut fb).unwrap();
        (copied, fb)
    };

    let expected_copy = vec![0, 0, 5, 6, 7, 8, 9, 10, 11, 12, 0, 0, 0, 0, 0, 0];
    let mut sw_mem = GuestMemory::new();
    let mut sw = GuestGlesContext::new();
    let (sw_copy, _) = run(&mut sw, &mut sw_mem);
    assert_eq!(sw_copy, expected_copy);

    if probe_angle().is_ok() {
        let mut gpu_mem = GuestMemory::new();
        let mut gpu = GuestGlesContext::new();
        gpu.try_enable_angle().unwrap();
        let (gpu_copy, gpu_fb) = run(&mut gpu, &mut gpu_mem);
        assert_eq!(gpu_copy, expected_copy);
        let px = pixel_at(&gpu_fb, 4, 2, 2);
        assert!(px[0].abs_diff(200) <= 1, "r={}", px[0]);
        assert!(px[1].abs_diff(128) <= 1, "g={}", px[1]);
        assert!(px[2].abs_diff(64) <= 1, "b={}", px[2]);
        assert_eq!(px[3], 255);
    }
}

#[test]
fn int_vertex_attrib_uniform_1ui_mat2_and_mat4_transpose_parity() {
    let _angle_guard = lock_angle_test();
    let vs = b"#version 300 es\n\
        layout(location=0) in vec2 a_pos;\n\
        layout(location=1) in ivec2 a_idx;\n\
        uniform mat4 u_mvp;\n\
        flat out ivec2 v_idx;\n\
        void main() {\n\
            v_idx = a_idx;\n\
            gl_Position = u_mvp * vec4(a_pos, 0.0, 1.0);\n\
        }\n";
    let fs = b"#version 300 es\n\
        precision mediump float;\n\
        flat in ivec2 v_idx;\n\
        uniform mat2 u_m2;\n\
        uniform uint u_scale;\n\
        out vec4 o_col;\n\
        void main() {\n\
            o_col = vec4(float(v_idx.x) / float(u_scale), u_m2[0][1], float(v_idx.y) / 255.0, 1.0);\n\
        }\n";

    // Interleaved: vec2 a_pos (8 bytes) + ivec2 a_idx (8 bytes) = 16 bytes/vertex.
    let mut verts = Vec::with_capacity(6 * 16);
    for (x, y) in [
        (-0.5f32, -1.0f32),
        (0.5, -1.0),
        (0.5, 1.0),
        (-0.5, -1.0),
        (0.5, 1.0),
        (-0.5, 1.0),
    ] {
        verts.extend_from_slice(&x.to_le_bytes());
        verts.extend_from_slice(&y.to_le_bytes());
        verts.extend_from_slice(&200i32.to_le_bytes());
        verts.extend_from_slice(&128i32.to_le_bytes());
    }
    // Row-major translation matrix (-0.5, 0, 0) uploaded with transpose=true.
    let row_major_mvp: [f32; 16] = [
        1.0, 0.0, 0.0, -0.5, // row 0
        0.0, 1.0, 0.0, 0.0, // row 1
        0.0, 0.0, 1.0, 0.0, // row 2
        0.0, 0.0, 0.0, 1.0, // row 3
    ];
    let m2_raw: [f32; 4] = [1.0, 0.75, 0.25, 1.0];

    let run = |gl: &mut GuestGlesContext, mem: &mut GuestMemory| -> Vec<u8> {
        mem.map(0x1_0000, vs.len(), Perms::READ, vs).unwrap();
        mem.map(0x1_1000, fs.len(), Perms::READ, fs).unwrap();
        mem.map(0x2_0000, verts.len(), Perms::READ, &verts).unwrap();
        mem.map(0x3_0000, 8 * 4 * 4, Perms::READ_WRITE, &[])
            .unwrap();

        gl.create_surface(8, 4).unwrap();
        let vs_id = gl
            .compile_shader(mem, ShaderKind::Vertex, 0x1_0000, vs.len())
            .unwrap();
        let fs_id = gl
            .compile_shader(mem, ShaderKind::Fragment, 0x1_1000, fs.len())
            .unwrap();
        let prog = gl.create_program(vs_id, fs_id).unwrap();
        gl.use_program(prog).unwrap();

        // Negative controls for vertex_attrib_i_pointer.
        assert!(
            gl.vertex_attrib_i_pointer(0, 2, IntAttribType::Int, 8, 0)
                .is_err()
        );
        assert_eq!(gl.get_error(), GL_INVALID_OPERATION);

        let vbo = gl.upload_buffer(mem, 0x2_0000, verts.len(), 16).unwrap();
        gl.bind_buffer(vbo).unwrap();
        assert!(
            gl.vertex_attrib_i_pointer(8, 2, IntAttribType::Int, 16, 0)
                .is_err()
        );
        assert!(
            gl.vertex_attrib_i_pointer(1, 5, IntAttribType::UnsignedInt, 16, 0)
                .is_err()
        );
        let _ = gl.get_error();

        gl.vertex_attrib_pointer(0, 2, 16, 0).unwrap();
        gl.enable_vertex_attrib_array(0, true).unwrap();
        gl.dispatch_command(
            mem,
            &GlesCommand::VertexAttribIPointer {
                location: 1,
                size: 2,
                data_type: IntAttribType::Int,
                stride: 16,
                offset: 8,
            },
        )
        .unwrap();
        gl.enable_vertex_attrib_array(1, true).unwrap();
        assert_eq!(gl.vertex_attrib_int_type(0).unwrap(), None);
        assert_eq!(
            gl.vertex_attrib_int_type(1).unwrap(),
            Some(IntAttribType::Int)
        );

        gl.dispatch_command(
            mem,
            &GlesCommand::SetUniform1ui {
                name: "u_scale".to_owned(),
                value: 255,
            },
        )
        .unwrap();
        gl.dispatch_command(
            mem,
            &GlesCommand::SetUniformMat2fv {
                name: "u_m2".to_owned(),
                value: m2_raw,
                transpose: true,
            },
        )
        .unwrap();
        gl.dispatch_command(
            mem,
            &GlesCommand::SetUniformMat4fvTranspose {
                name: "u_mvp".to_owned(),
                value: row_major_mvp,
                transpose: true,
            },
        )
        .unwrap();

        gl.clear_color(0.0, 0.0, 0.0, 1.0);
        gl.clear().unwrap();
        gl.draw_arrays(DrawMode::Triangles, 0, 6).unwrap();
        let mut fb = vec![0u8; 8 * 4 * 4];
        gl.read_pixels_rgba8(mem, 0x3_0000, 8, 4).unwrap();
        mem.read(0x3_0000, &mut fb).unwrap();
        fb
    };

    let mut sw_mem = GuestMemory::new();
    let mut sw = GuestGlesContext::new();
    let sw_fb = run(&mut sw, &mut sw_mem);
    // Left half covered (non-black), right half untouched (black) proves row-major transpose.
    assert_eq!(pixel_at(&sw_fb, 8, 1, 2), [255, 255, 255, 255]);
    assert_eq!(pixel_at(&sw_fb, 8, 6, 2), [0, 0, 0, 255]);

    if probe_angle().is_ok() {
        let mut gpu_mem = GuestMemory::new();
        let mut gpu = GuestGlesContext::new();
        gpu.try_enable_angle().unwrap();
        let gpu_fb = run(&mut gpu, &mut gpu_mem);
        // Right half stays black (proves transposed u_mvp on ANGLE D3D11).
        assert_eq!(pixel_at(&gpu_fb, 8, 6, 2), [0, 0, 0, 255]);
        // Left half reflects exact integer vertex attrib + u_scale + transposed u_m2[0][1]=0.25!
        let px = pixel_at(&gpu_fb, 8, 1, 2);
        assert!(px[0].abs_diff(200) <= 1, "r={}", px[0]);
        assert!(px[1].abs_diff(64) <= 1, "g={}", px[1]);
        assert!(px[2].abs_diff(128) <= 1, "b={}", px[2]);
        assert_eq!(px[3], 255);
    }
}

#[test]
fn fence_sync_and_tex_storage_2d_parity_software_and_angle() {
    let _angle_guard = lock_angle_test();
    let vs = b"#version 300 es\nlayout(location=0) in vec2 a_pos;\nlayout(location=1) in vec2 a_uv;\nout vec2 v_uv;\nvoid main() { v_uv = a_uv; gl_Position = vec4(a_pos, 0.0, 1.0); }\n";
    let fs = b"#version 300 es\nprecision mediump float;\nuniform sampler2D u_tex;\nin vec2 v_uv;\nout vec4 o_col;\nvoid main() { o_col = texture(u_tex, v_uv); }\n";
    let quad_uv = f32s_to_bytes(&[
        -1.0, -1.0, 0.0, 0.0, 1.0, -1.0, 1.0, 0.0, 1.0, 1.0, 1.0, 1.0, -1.0, -1.0, 0.0, 0.0, 1.0,
        1.0, 1.0, 1.0, -1.0, 1.0, 0.0, 1.0,
    ]);
    // 4x4 RGBA8 gradient pattern.
    let mut img = Vec::with_capacity(4 * 4 * 4);
    for y in 0..4u8 {
        for x in 0..4u8 {
            img.extend_from_slice(&[x * 80, y * 80, 128, 255]);
        }
    }

    let run = |gl: &mut GuestGlesContext, mem: &mut GuestMemory| -> (Vec<u8>, SyncStatus) {
        mem.map(0x1_0000, vs.len(), Perms::READ, vs).unwrap();
        mem.map(0x1_1000, fs.len(), Perms::READ, fs).unwrap();
        mem.map(0x2_0000, quad_uv.len(), Perms::READ, &quad_uv)
            .unwrap();
        mem.map(0x2_1000, img.len(), Perms::READ, &img).unwrap();
        mem.map(0x3_0000, 4 * 4 * 4, Perms::READ_WRITE, &[])
            .unwrap();

        gl.create_surface(4, 4).unwrap();
        let vs_id = gl
            .compile_shader(mem, ShaderKind::Vertex, 0x1_0000, vs.len())
            .unwrap();
        let fs_id = gl
            .compile_shader(mem, ShaderKind::Fragment, 0x1_1000, fs.len())
            .unwrap();
        let prog = gl.create_program(vs_id, fs_id).unwrap();
        gl.use_program(prog).unwrap();
        gl.set_uniform_1i("u_tex", 0).unwrap();

        // Negative controls for tex_storage_2d.
        assert!(
            gl.tex_storage_2d(0, TextureStorageFormat::Rgba8, 4, 4)
                .is_err()
        );
        assert!(
            gl.tex_storage_2d(5, TextureStorageFormat::Rgba8, 4, 4)
                .is_err()
        );
        assert!(
            gl.tex_storage_2d(1, TextureStorageFormat::Rgba8, 0, 4)
                .is_err()
        );
        assert_eq!(gl.get_error(), GL_INVALID_VALUE);

        // Immutable RGBA8 4x4 with 3 mip levels + tex_sub_image_2d fill.
        let GlesCommandResult::Handle(tex) = gl
            .dispatch_command(
                mem,
                &GlesCommand::TexStorage2d {
                    levels: 3,
                    format: TextureStorageFormat::Rgba8,
                    width: 4,
                    height: 4,
                },
            )
            .unwrap()
        else {
            panic!("expected texture handle");
        };
        assert_eq!(gl.texture_immutable_levels(tex).unwrap(), 3);
        assert_eq!(gl.mipmap_levels(tex).unwrap(), 3);
        gl.tex_sub_image_2d_rgba8(mem, tex, 0, 0, 4, 4, 0x2_1000)
            .unwrap();
        gl.set_texture_params(
            tex,
            TextureParams {
                min_filter: TextureFilter::Nearest,
                mag_filter: TextureFilter::Nearest,
                wrap_s: TextureWrap::ClampToEdge,
                wrap_t: TextureWrap::ClampToEdge,
            },
        )
        .unwrap();
        gl.generate_mipmap(tex).unwrap();

        // Immutable DepthComponent24 attaches to FBO as Complete and rejects RGBA8 sub-upload.
        let dtex = gl
            .tex_storage_2d(1, TextureStorageFormat::DepthComponent24, 4, 4)
            .unwrap();
        assert!(
            gl.tex_sub_image_2d_rgba8(mem, dtex, 0, 0, 4, 4, 0x2_1000)
                .is_err()
        );
        assert_eq!(gl.get_error(), GL_INVALID_OPERATION);
        let fbo = gl.create_framebuffer().unwrap();
        gl.bind_framebuffer(Some(fbo)).unwrap();
        gl.framebuffer_texture_2d_attachment(FramebufferAttachment::Depth, Some(dtex))
            .unwrap();
        assert_eq!(
            gl.check_framebuffer_status().unwrap(),
            FramebufferStatus::Complete
        );
        gl.bind_framebuffer(None).unwrap();

        // Draw immutable RGBA8 texture onto default 4x4 surface.
        gl.set_active_texture(0).unwrap();
        gl.bind_texture(Some(tex)).unwrap();
        let vbo = gl.upload_buffer(mem, 0x2_0000, quad_uv.len(), 16).unwrap();
        gl.bind_buffer(vbo).unwrap();
        gl.vertex_attrib_pointer(0, 2, 16, 0).unwrap();
        gl.enable_vertex_attrib_array(0, true).unwrap();
        gl.vertex_attrib_pointer(1, 2, 16, 8).unwrap();
        gl.enable_vertex_attrib_array(1, true).unwrap();
        gl.clear_color(0.0, 0.0, 0.0, 1.0);
        gl.clear().unwrap();
        gl.draw_arrays(DrawMode::Triangles, 0, 6).unwrap();

        // Sync negative controls + fence/wait/delete roundtrip.
        assert!(gl.client_wait_sync(999, 0, 0).is_err());
        assert!(gl.delete_sync(999).is_err());
        assert_eq!(gl.get_error(), GL_INVALID_VALUE);

        let GlesCommandResult::Handle(sync) =
            gl.dispatch_command(mem, &GlesCommand::FenceSync).unwrap()
        else {
            panic!("expected sync handle");
        };
        assert!(gl.client_wait_sync(sync, 0x2, 0).is_err());
        assert_eq!(gl.get_error(), GL_INVALID_VALUE);
        let GlesCommandResult::SyncStatus(status) = gl
            .dispatch_command(
                mem,
                &GlesCommand::ClientWaitSync {
                    sync,
                    flags: GL_SYNC_FLUSH_COMMANDS_BIT,
                    timeout_ns: 1_000_000_000,
                },
            )
            .unwrap()
        else {
            panic!("expected SyncStatus");
        };
        gl.dispatch_command(mem, &GlesCommand::DeleteSync(sync))
            .unwrap();
        assert!(gl.client_wait_sync(sync, 0, 0).is_err());
        let _ = gl.get_error();

        let mut fb = vec![0u8; 4 * 4 * 4];
        gl.read_pixels_rgba8(mem, 0x3_0000, 4, 4).unwrap();
        mem.read(0x3_0000, &mut fb).unwrap();
        (fb, status)
    };

    let mut sw_mem = GuestMemory::new();
    let mut sw = GuestGlesContext::new();
    let (sw_fb, sw_status) = run(&mut sw, &mut sw_mem);
    assert_eq!(sw_status, SyncStatus::AlreadySignaled);
    assert_eq!(sw_fb, img);

    if probe_angle().is_ok() {
        let mut gpu_mem = GuestMemory::new();
        let mut gpu = GuestGlesContext::new();
        gpu.try_enable_angle().unwrap();
        let (gpu_fb, gpu_status) = run(&mut gpu, &mut gpu_mem);
        assert!(matches!(
            gpu_status,
            SyncStatus::AlreadySignaled | SyncStatus::ConditionSatisfied
        ));
        assert_eq!(gpu_fb, sw_fb);
    }
}

#[test]
fn egl_command_lifecycle_hidden_window_draw_swap_and_terminate() {
    let _angle_guard = lock_angle_test();
    let tri = f32s_to_bytes(&[-1.0, -1.0, 1.0, -1.0, -1.0, 1.0]);

    let run_lifecycle = |gl: &mut GuestGlesContext,
                         mem: &mut GuestMemory,
                         use_angle: bool,
                         hidden_window: bool|
     -> Vec<u8> {
        mem.map(0x2_0000, tri.len(), Perms::READ, &tri).unwrap();
        mem.map(0x3_0000, 16 * 16 * 4, Perms::READ_WRITE, &[])
            .unwrap();

        // Negative control: bad display id.
        assert!(
            gl.dispatch_egl_command(&EglCommand::GetDisplay { display_id: 99 })
                .is_err()
        );
        assert_eq!(
            gl.dispatch_egl_command(&EglCommand::GetError).unwrap(),
            EglCommandResult::Error(EGL_BAD_DISPLAY)
        );
        assert_eq!(
            gl.dispatch_egl_command(&EglCommand::GetError).unwrap(),
            EglCommandResult::Error(EGL_SUCCESS)
        );

        let EglCommandResult::Handle(display) = gl
            .dispatch_egl_command(&EglCommand::GetDisplay {
                display_id: EGL_DEFAULT_DISPLAY,
            })
            .unwrap()
        else {
            panic!("expected display handle");
        };

        // Negative control: ChooseConfig before Initialize.
        assert!(
            gl.dispatch_egl_command(&EglCommand::ChooseConfig {
                display,
                red: 8,
                green: 8,
                blue: 8,
                alpha: 8,
                depth: 24,
                stencil: 8,
            })
            .is_err()
        );
        assert_eq!(
            gl.dispatch_egl_command(&EglCommand::GetError).unwrap(),
            EglCommandResult::Error(EGL_NOT_INITIALIZED)
        );

        let EglCommandResult::Version { major, minor } = gl
            .dispatch_egl_command(&EglCommand::Initialize { display, use_angle })
            .unwrap()
        else {
            panic!("expected EGL version");
        };
        assert_eq!((major, minor), (1, 5));
        assert!(gl.egl_is_initialized());

        let EglCommandResult::Handle(config) = gl
            .dispatch_egl_command(&EglCommand::ChooseConfig {
                display,
                red: 8,
                green: 8,
                blue: 8,
                alpha: 8,
                depth: 24,
                stencil: 8,
            })
            .unwrap()
        else {
            panic!("expected config handle");
        };

        if !use_angle {
            // Hidden Win32 window surface must fail closed without ANGLE.
            assert!(
                gl.dispatch_egl_command(&EglCommand::CreateHiddenWindowSurface {
                    display,
                    config,
                    width: 16,
                    height: 16,
                })
                .is_err()
            );
            assert_eq!(
                gl.dispatch_egl_command(&EglCommand::GetError).unwrap(),
                EglCommandResult::Error(EGL_BAD_ACCESS)
            );
        }

        let EglCommandResult::Handle(ctx) = gl
            .dispatch_egl_command(&EglCommand::CreateContext {
                display,
                config,
                client_version: 3,
            })
            .unwrap()
        else {
            panic!("expected context handle");
        };

        let surf_cmd = if hidden_window {
            EglCommand::CreateHiddenWindowSurface {
                display,
                config,
                width: 16,
                height: 16,
            }
        } else {
            EglCommand::CreatePbufferSurface {
                display,
                config,
                width: 16,
                height: 16,
            }
        };
        let EglCommandResult::Handle(surface) = gl.dispatch_egl_command(&surf_cmd).unwrap() else {
            panic!("expected surface handle");
        };

        // Negative controls: bad query attr, mismatched draw/read, swap before MakeCurrent, bad ctx destroy.
        assert!(
            gl.dispatch_egl_command(&EglCommand::QuerySurface {
                display,
                surface,
                attribute: 0xDEAD,
            })
            .is_err()
        );
        assert_eq!(
            gl.dispatch_egl_command(&EglCommand::GetError).unwrap(),
            EglCommandResult::Error(EGL_BAD_ATTRIBUTE)
        );
        assert!(
            gl.dispatch_egl_command(&EglCommand::MakeCurrent {
                display,
                draw_surface: Some(surface),
                read_surface: None,
                context: Some(ctx),
            })
            .is_err()
        );
        assert_eq!(
            gl.dispatch_egl_command(&EglCommand::GetError).unwrap(),
            EglCommandResult::Error(EGL_BAD_CURRENT_SURFACE)
        );
        assert!(
            gl.dispatch_egl_command(&EglCommand::SwapBuffers { display, surface })
                .is_err()
        );
        assert_eq!(
            gl.dispatch_egl_command(&EglCommand::GetError).unwrap(),
            EglCommandResult::Error(EGL_BAD_CURRENT_SURFACE)
        );
        assert!(
            gl.dispatch_egl_command(&EglCommand::DestroyContext {
                display,
                context: 9999,
            })
            .is_err()
        );
        assert_eq!(
            gl.dispatch_egl_command(&EglCommand::GetError).unwrap(),
            EglCommandResult::Error(EGL_BAD_CONTEXT)
        );

        gl.dispatch_egl_command(&EglCommand::MakeCurrent {
            display,
            draw_surface: Some(surface),
            read_surface: Some(surface),
            context: Some(ctx),
        })
        .unwrap();
        if hidden_window {
            assert_eq!(gl.angle_window_is_hidden(), Some(true));
        }
        gl.dispatch_egl_command(&EglCommand::SwapInterval {
            display,
            interval: 0,
        })
        .unwrap();
        assert_eq!(
            gl.dispatch_egl_command(&EglCommand::QuerySurface {
                display,
                surface,
                attribute: EGL_WIDTH,
            })
            .unwrap(),
            EglCommandResult::Int(16)
        );
        assert_eq!(
            gl.dispatch_egl_command(&EglCommand::QuerySurface {
                display,
                surface,
                attribute: EGL_HEIGHT,
            })
            .unwrap(),
            EglCommandResult::Int(16)
        );

        // Full GlesCommand shader/VBO/draw pipeline over the EGL surface.
        let prog = setup_basic_program(gl, mem);
        let vbo = gl.upload_buffer(mem, 0x2_0000, tri.len(), 8).unwrap();
        gl.bind_buffer(vbo).unwrap();
        gl.vertex_attrib_pointer(0, 2, 8, 0).unwrap();
        gl.enable_vertex_attrib_array(0, true).unwrap();
        gl.dispatch_command(mem, &GlesCommand::UseProgram(prog))
            .unwrap();
        gl.dispatch_command(
            mem,
            &GlesCommand::ClearColor {
                r: 0.0,
                g: 0.0,
                b: 1.0,
                a: 1.0,
            },
        )
        .unwrap();
        gl.dispatch_command(
            mem,
            &GlesCommand::Clear {
                color: true,
                depth: false,
                stencil: false,
            },
        )
        .unwrap();
        gl.dispatch_command(
            mem,
            &GlesCommand::SetUniform4f {
                name: "u_color".to_owned(),
                value: [1.0, 0.0, 0.0, 1.0],
            },
        )
        .unwrap();
        gl.dispatch_command(
            mem,
            &GlesCommand::DrawArrays {
                mode: DrawMode::Triangles,
                first: 0,
                count: 3,
            },
        )
        .unwrap();

        // Read back BEFORE SwapBuffers on hidden Win32 HWND.
        let mut fb = vec![0u8; 16 * 16 * 4];
        gl.dispatch_command(
            mem,
            &GlesCommand::ReadPixelsRgba8 {
                dst_addr: 0x3_0000,
                width: 16,
                height: 16,
            },
        )
        .unwrap();
        mem.read(0x3_0000, &mut fb).unwrap();

        gl.dispatch_egl_command(&EglCommand::SwapBuffers { display, surface })
            .unwrap();
        assert_eq!(gl.egl_swap_count(), 1);

        gl.dispatch_egl_command(&EglCommand::DestroySurface { display, surface })
            .unwrap();
        gl.dispatch_egl_command(&EglCommand::DestroyContext {
            display,
            context: ctx,
        })
        .unwrap();
        gl.dispatch_egl_command(&EglCommand::Terminate { display })
            .unwrap();
        assert!(!gl.egl_is_initialized());
        assert_eq!(gl.backend_kind(), RenderBackendKind::Software);

        // Post-terminate operations must fail closed.
        assert!(matches!(
            gl.draw_arrays(DrawMode::Triangles, 0, 3),
            Err(GlesError::NoSurface)
        ));
        assert!(matches!(
            gl.read_pixels_rgba8(mem, 0x3_0000, 16, 16),
            Err(GlesError::NoSurface)
        ));
        assert!(
            gl.dispatch_egl_command(&EglCommand::ChooseConfig {
                display,
                red: 8,
                green: 8,
                blue: 8,
                alpha: 8,
                depth: 24,
                stencil: 8,
            })
            .is_err()
        );
        assert_eq!(
            gl.dispatch_egl_command(&EglCommand::GetError).unwrap(),
            EglCommandResult::Error(EGL_NOT_INITIALIZED)
        );
        fb
    };

    let mut sw_mem = GuestMemory::new();
    let mut sw = GuestGlesContext::new();
    let sw_fb = run_lifecycle(&mut sw, &mut sw_mem, false, false);
    assert_eq!(pixel_at(&sw_fb, 16, 2, 2), [255, 0, 0, 255]);
    assert_eq!(pixel_at(&sw_fb, 16, 13, 13), [0, 0, 255, 255]);

    if probe_angle().is_ok() {
        let mut gpu_mem = GuestMemory::new();
        let mut gpu = GuestGlesContext::new();
        let gpu_fb = run_lifecycle(&mut gpu, &mut gpu_mem, true, true);
        assert_eq!(gpu_fb, sw_fb);
    }
}

#[test]
fn sampler_objects_tex_parameter_f_get_string_i_and_read_buffer_parity() {
    let _angle_guard = lock_angle_test();
    let vs = b"#version 300 es\nlayout(location=0) in vec2 a_pos;\nlayout(location=1) in vec2 a_uv;\nout vec2 v_uv;\nvoid main() { v_uv = a_uv; gl_Position = vec4(a_pos, 0.0, 1.0); }\n";
    let fs = b"#version 300 es\nprecision mediump float;\nuniform sampler2D u_tex;\nin vec2 v_uv;\nout vec4 o_col;\nvoid main() { o_col = texture(u_tex, v_uv); }\n";
    // 2x1 RGBA8 texture: texel 0 = red, texel 1 = blue.
    let tex_2x1: [u8; 8] = [255, 0, 0, 255, 0, 0, 255, 255];
    let verts = f32s_to_bytes(&[
        -1.0, -1.0, 0.0, 0.0, 1.0, -1.0, 2.0, 0.0, 1.0, 1.0, 2.0, 1.0, -1.0, -1.0, 0.0, 0.0, 1.0,
        1.0, 2.0, 1.0, -1.0, 1.0, 0.0, 1.0,
    ]);

    let run = |gl: &mut GuestGlesContext, mem: &mut GuestMemory| -> (Vec<u8>, Vec<u8>, i32) {
        mem.map(0x1_0000, vs.len(), Perms::READ, vs).unwrap();
        mem.map(0x1_1000, fs.len(), Perms::READ, fs).unwrap();
        mem.map(0x2_0000, verts.len(), Perms::READ, &verts).unwrap();
        mem.map(0x2_1000, tex_2x1.len(), Perms::READ, &tex_2x1)
            .unwrap();
        mem.map(0x3_0000, 8 * 4 * 4, Perms::READ_WRITE, &[])
            .unwrap();

        gl.create_surface(8, 4).unwrap();
        let vs_id = gl
            .compile_shader(mem, ShaderKind::Vertex, 0x1_0000, vs.len())
            .unwrap();
        let fs_id = gl
            .compile_shader(mem, ShaderKind::Fragment, 0x1_1000, fs.len())
            .unwrap();
        let prog = gl.create_program(vs_id, fs_id).unwrap();
        gl.use_program(prog).unwrap();
        gl.set_uniform_1i("u_tex", 0).unwrap();

        let vbo = gl.upload_buffer(mem, 0x2_0000, verts.len(), 16).unwrap();
        gl.bind_buffer(vbo).unwrap();
        gl.vertex_attrib_pointer(0, 2, 16, 0).unwrap();
        gl.enable_vertex_attrib_array(0, true).unwrap();
        gl.vertex_attrib_pointer(1, 2, 16, 8).unwrap();
        gl.enable_vertex_attrib_array(1, true).unwrap();

        let tex = gl.upload_texture_rgba8(mem, 0x2_1000, 2, 1).unwrap();
        gl.set_texture_params(
            tex,
            TextureParams {
                min_filter: TextureFilter::Nearest,
                mag_filter: TextureFilter::Nearest,
                wrap_s: TextureWrap::ClampToEdge,
                wrap_t: TextureWrap::ClampToEdge,
            },
        )
        .unwrap();

        // Exercise tex_parameter_f, pixel_store_i, active_texture, read_buffer + negative controls.
        assert!(
            gl.tex_parameter_f(tex, GL_TEXTURE_MAX_LOD, f32::NAN)
                .is_err()
        );
        assert_eq!(gl.get_error(), GL_INVALID_VALUE);
        assert!(gl.pixel_store_i(GL_PACK_ALIGNMENT, 3).is_err());
        assert!(gl.read_buffer(GL_COLOR_ATTACHMENT0).is_err());
        assert!(gl.get_string_i(0xDEAD, 0).is_err());
        let _ = gl.get_error();

        gl.dispatch_command(
            mem,
            &GlesCommand::TexParameterF {
                texture: tex,
                pname: GL_TEXTURE_MAX_LOD,
                value: 4.0,
            },
        )
        .unwrap();
        gl.dispatch_command(
            mem,
            &GlesCommand::PixelStoreI {
                pname: GL_PACK_ALIGNMENT,
                param: 1,
            },
        )
        .unwrap();
        gl.dispatch_command(mem, &GlesCommand::ActiveTexture(0))
            .unwrap();
        gl.dispatch_command(mem, &GlesCommand::ReadBuffer(GL_BACK))
            .unwrap();
        gl.bind_texture(Some(tex)).unwrap();

        // Pass 1: NO sampler bound -> texture Nearest + ClampToEdge.
        gl.clear_color(0.0, 0.0, 0.0, 1.0);
        gl.clear().unwrap();
        gl.draw_arrays(DrawMode::Triangles, 0, 6).unwrap();
        let mut fb_tex = vec![0u8; 8 * 4 * 4];
        gl.read_pixels_rgba8(mem, 0x3_0000, 8, 4).unwrap();
        mem.read(0x3_0000, &mut fb_tex).unwrap();

        // Sampler object overrides texture params to Linear + Repeat.
        let GlesCommandResult::Handle(sampler) =
            gl.dispatch_command(mem, &GlesCommand::GenSampler).unwrap()
        else {
            panic!("expected sampler handle");
        };
        assert!(gl.bind_sampler(9, Some(sampler)).is_err());
        assert!(
            gl.sampler_parameter_i(999, GL_TEXTURE_WRAP_S, 0x2901)
                .is_err()
        );
        assert!(gl.sampler_parameter_i(sampler, 0xDEAD, 0).is_err());
        let _ = gl.get_error();

        for (pname, val) in [
            (GL_TEXTURE_MIN_FILTER, TextureFilter::Linear as i32),
            (GL_TEXTURE_MAG_FILTER, TextureFilter::Linear as i32),
            (GL_TEXTURE_WRAP_S, TextureWrap::Repeat as i32),
            (GL_TEXTURE_WRAP_T, TextureWrap::Repeat as i32),
        ] {
            gl.dispatch_command(
                mem,
                &GlesCommand::SamplerParameterI {
                    sampler,
                    pname,
                    value: val,
                },
            )
            .unwrap();
        }
        gl.dispatch_command(
            mem,
            &GlesCommand::BindSampler {
                unit: 0,
                sampler: Some(sampler),
            },
        )
        .unwrap();

        // Pass 2: sampler bound -> Linear + Repeat overrides Nearest + ClampToEdge!
        gl.clear().unwrap();
        gl.draw_arrays(DrawMode::Triangles, 0, 6).unwrap();
        let mut fb_sampler = vec![0u8; 8 * 4 * 4];
        gl.read_pixels_rgba8(mem, 0x3_0000, 8, 4).unwrap();
        mem.read(0x3_0000, &mut fb_sampler).unwrap();

        gl.dispatch_command(
            mem,
            &GlesCommand::BindSampler {
                unit: 0,
                sampler: None,
            },
        )
        .unwrap();
        gl.dispatch_command(mem, &GlesCommand::DeleteSampler(sampler))
            .unwrap();
        assert!(gl.bind_sampler(0, Some(sampler)).is_err());
        let _ = gl.get_error();

        let num_ext = gl.get_integer_v(GlesCap::NumExtensions).unwrap();
        (fb_tex, fb_sampler, num_ext)
    };

    let mut sw_mem = GuestMemory::new();
    let mut sw = GuestGlesContext::new();
    let (sw_tex, sw_sampler, sw_ext) = run(&mut sw, &mut sw_mem);
    assert_eq!(sw_ext, 0);
    assert!(sw.get_string_i(GL_EXTENSIONS, 0).is_err());
    assert_eq!(pixel_at(&sw_tex, 8, 4, 0), [0, 0, 255, 255]); // Nearest+Clamp u=1.125 -> blue
    assert!(pixel_at(&sw_sampler, 8, 0, 0)[2] > 0); // Linear+Repeat u=0.125 wraps to blue
    assert!(pixel_at(&sw_sampler, 8, 4, 0)[0] > pixel_at(&sw_sampler, 8, 4, 0)[2]); // wraps to red

    if probe_angle().is_ok() {
        let mut gpu_mem = GuestMemory::new();
        let mut gpu = GuestGlesContext::new();
        gpu.try_enable_angle().unwrap();
        let (gpu_tex, gpu_sampler, gpu_ext) = run(&mut gpu, &mut gpu_mem);
        assert!(gpu_ext > 0);
        let GlesCommandResult::Text(ext0) = gpu
            .dispatch_command(
                &mut gpu_mem,
                &GlesCommand::GetStringI {
                    name: GL_EXTENSIONS,
                    index: 0,
                },
            )
            .unwrap()
        else {
            panic!("expected Text");
        };
        assert!(!ext0.is_empty());
        assert_pixels_near(&gpu_tex, &sw_tex, 2, "tex_nearest_clamp");
        assert_pixels_near(&gpu_sampler, &sw_sampler, 2, "sampler_linear_repeat");
    }
}

#[test]
fn wave13_egl_config_context_procs_and_gles_introspection_copy_parity() {
    let _angle_guard = lock_angle_test();
    let vs_solid = b"#version 300 es\nlayout(location=0) in vec2 a_pos;\nvoid main() { gl_Position = vec4(a_pos, 0.0, 1.0); }\n";
    let fs_solid = b"#version 300 es\nprecision mediump float;\nuniform vec4 u_color;\nout vec4 o_col;\nvoid main() { o_col = u_color; }\n";
    let vs_tex = b"#version 300 es\nlayout(location=0) in vec2 a_pos;\nlayout(location=1) in vec2 a_uv;\nout vec2 v_uv;\nvoid main() { v_uv = a_uv; gl_Position = vec4(a_pos, 0.0, 1.0); }\n";
    let fs_tex = b"#version 300 es\nprecision mediump float;\nuniform sampler2D u_tex;\nin vec2 v_uv;\nout vec4 o_col;\nvoid main() { o_col = texture(u_tex, v_uv); }\n";
    let tri = f32s_to_bytes(&[-1.0, -1.0, 1.0, -1.0, -1.0, 1.0]);
    let quad_uv = f32s_to_bytes(&[
        -1.0, -1.0, 0.0, 0.0, 1.0, -1.0, 1.0, 0.0, 1.0, 1.0, 1.0, 1.0, -1.0, -1.0, 0.0, 0.0, 1.0,
        1.0, 1.0, 1.0, -1.0, 1.0, 0.0, 1.0,
    ]);
    let zero_8x8 = vec![0u8; 8 * 8 * 4];
    let dummy_comp = vec![0xAAu8; 16];

    let run = |gl: &mut GuestGlesContext, mem: &mut GuestMemory, use_angle: bool| -> Vec<u8> {
        mem.map(0x1_0000, vs_solid.len(), Perms::READ, vs_solid)
            .unwrap();
        mem.map(0x1_1000, fs_solid.len(), Perms::READ, fs_solid)
            .unwrap();
        mem.map(0x1_2000, vs_tex.len(), Perms::READ, vs_tex)
            .unwrap();
        mem.map(0x1_3000, fs_tex.len(), Perms::READ, fs_tex)
            .unwrap();
        mem.map(0x2_0000, tri.len(), Perms::READ, &tri).unwrap();
        mem.map(0x2_1000, quad_uv.len(), Perms::READ, &quad_uv)
            .unwrap();
        mem.map(0x2_2000, zero_8x8.len(), Perms::READ, &zero_8x8)
            .unwrap();
        mem.map(0x2_3000, dummy_comp.len(), Perms::READ, &dummy_comp)
            .unwrap();
        mem.map(0x3_0000, 8 * 8 * 4, Perms::READ_WRITE, &[])
            .unwrap();

        // 1. EGL config attrib, current context, and proc address lookup.
        let EglCommandResult::Handle(display) = gl
            .dispatch_egl_command(&EglCommand::GetDisplay {
                display_id: EGL_DEFAULT_DISPLAY,
            })
            .unwrap()
        else {
            panic!("expected display");
        };
        gl.dispatch_egl_command(&EglCommand::Initialize { display, use_angle })
            .unwrap();
        let EglCommandResult::Handle(config) = gl
            .dispatch_egl_command(&EglCommand::ChooseConfig {
                display,
                red: 8,
                green: 8,
                blue: 8,
                alpha: 8,
                depth: 24,
                stencil: 8,
            })
            .unwrap()
        else {
            panic!("expected config");
        };
        for (attr, expected) in [
            (EGL_RED_SIZE, 8),
            (EGL_GREEN_SIZE, 8),
            (EGL_BLUE_SIZE, 8),
            (EGL_ALPHA_SIZE, 8),
            (EGL_DEPTH_SIZE, 24),
            (EGL_STENCIL_SIZE, 8),
        ] {
            assert_eq!(
                gl.dispatch_egl_command(&EglCommand::GetConfigAttrib {
                    display,
                    config,
                    attribute: attr,
                })
                .unwrap(),
                EglCommandResult::Int(expected)
            );
        }
        let EglCommandResult::Int(rt) = gl
            .dispatch_egl_command(&EglCommand::GetConfigAttrib {
                display,
                config,
                attribute: EGL_RENDERABLE_TYPE,
            })
            .unwrap()
        else {
            panic!("expected Int");
        };
        assert_ne!(rt & 0x0040, 0); // EGL_OPENGL_ES3_BIT
        assert!(
            gl.dispatch_egl_command(&EglCommand::GetConfigAttrib {
                display,
                config,
                attribute: 0xDEAD,
            })
            .is_err()
        );
        assert_eq!(
            gl.dispatch_egl_command(&EglCommand::GetError).unwrap(),
            EglCommandResult::Error(EGL_BAD_ATTRIBUTE)
        );

        assert_eq!(
            gl.dispatch_egl_command(&EglCommand::GetCurrentContext)
                .unwrap(),
            EglCommandResult::OptionalHandle(None)
        );
        let EglCommandResult::Handle(ctx) = gl
            .dispatch_egl_command(&EglCommand::CreateContext {
                display,
                config,
                client_version: 3,
            })
            .unwrap()
        else {
            panic!("expected ctx");
        };
        let EglCommandResult::Handle(surface) = gl
            .dispatch_egl_command(&EglCommand::CreatePbufferSurface {
                display,
                config,
                width: 8,
                height: 8,
            })
            .unwrap()
        else {
            panic!("expected surface");
        };
        gl.dispatch_egl_command(&EglCommand::MakeCurrent {
            display,
            draw_surface: Some(surface),
            read_surface: Some(surface),
            context: Some(ctx),
        })
        .unwrap();
        assert_eq!(
            gl.dispatch_egl_command(&EglCommand::GetCurrentContext)
                .unwrap(),
            EglCommandResult::OptionalHandle(Some(ctx))
        );

        for name in [
            "eglGetConfigAttrib",
            "eglGetCurrentContext",
            "eglGetProcAddress",
            "glBindAttribLocation",
            "glCompressedTexImage2D",
            "glCompressedTexSubImage2D",
            "glCopyTexSubImage2D",
            "glGetActiveUniform",
            "glGetUniformLocation",
            "glReleaseShaderCompiler",
            "glTexParameterfv",
        ] {
            assert_eq!(
                gl.dispatch_egl_command(&EglCommand::GetProcAddress {
                    name: name.to_owned(),
                })
                .unwrap(),
                EglCommandResult::Bool(true),
                "expected proc supported: {name}"
            );
        }
        assert_eq!(
            gl.dispatch_egl_command(&EglCommand::GetProcAddress {
                name: "glDoesNotExist".to_owned(),
            })
            .unwrap(),
            EglCommandResult::Bool(false)
        );

        // 2. GLES shader introspection, BindAttribLocation, ReleaseShaderCompiler, TexParameterFv.
        let vs_s = gl
            .compile_shader(mem, ShaderKind::Vertex, 0x1_0000, vs_solid.len())
            .unwrap();
        let fs_s = gl
            .compile_shader(mem, ShaderKind::Fragment, 0x1_1000, fs_solid.len())
            .unwrap();
        let prog_s = gl.create_program(vs_s, fs_s).unwrap();
        let vs_t = gl
            .compile_shader(mem, ShaderKind::Vertex, 0x1_2000, vs_tex.len())
            .unwrap();
        let fs_t = gl
            .compile_shader(mem, ShaderKind::Fragment, 0x1_3000, fs_tex.len())
            .unwrap();
        let prog_t = gl.create_program(vs_t, fs_t).unwrap();

        gl.dispatch_command(
            mem,
            &GlesCommand::BindAttribLocation {
                program: prog_s,
                index: 0,
                name: "a_pos".to_owned(),
            },
        )
        .unwrap();
        assert!(
            gl.bind_attrib_location(prog_s, 8, "a_pos").is_err(),
            "location 8 must fail"
        );
        let _ = gl.get_error();

        let GlesCommandResult::I32(loc_ok) = gl
            .dispatch_command(
                mem,
                &GlesCommand::GetUniformLocation {
                    program: prog_s,
                    name: "u_color".to_owned(),
                },
            )
            .unwrap()
        else {
            panic!("expected I32");
        };
        assert!(loc_ok >= 0);
        let GlesCommandResult::I32(loc_miss) = gl
            .dispatch_command(
                mem,
                &GlesCommand::GetUniformLocation {
                    program: prog_s,
                    name: "u_missing".to_owned(),
                },
            )
            .unwrap()
        else {
            panic!("expected I32");
        };
        assert_eq!(loc_miss, -1);

        let GlesCommandResult::ActiveUniform(u0) = gl
            .dispatch_command(
                mem,
                &GlesCommand::GetActiveUniform {
                    program: prog_s,
                    index: 0,
                },
            )
            .unwrap()
        else {
            panic!("expected ActiveUniform");
        };
        assert_eq!(u0.name, "u_color");
        assert_eq!(u0.size, 1);
        assert_eq!(u0.gl_type, 0x8B52); // GL_FLOAT_VEC4

        gl.dispatch_command(mem, &GlesCommand::ReleaseShaderCompiler)
            .unwrap();

        // 3. Compressed texture negative controls (fail-closed on SW and unknown format on ANGLE).
        assert!(
            gl.dispatch_command(
                mem,
                &GlesCommand::CompressedTexImage2d {
                    level: 0,
                    internal_format: 0xDEAD,
                    width: 4,
                    height: 4,
                    data_addr: 0x2_3000,
                    byte_len: dummy_comp.len(),
                },
            )
            .is_err()
        );
        let _ = gl.get_error();

        // 4. TexParameterFv + CopyTexSubImage2d pixel-exact roundtrip.
        let tex = gl.upload_texture_rgba8(mem, 0x2_2000, 8, 8).unwrap();
        assert!(gl.tex_parameter_fv(tex, GL_TEXTURE_MAX_LOD, &[]).is_err());
        let _ = gl.get_error();
        gl.dispatch_command(
            mem,
            &GlesCommand::TexParameterFv {
                texture: tex,
                pname: GL_TEXTURE_MAX_LOD,
                values: vec![3.0],
            },
        )
        .unwrap();
        gl.set_texture_params(
            tex,
            TextureParams {
                min_filter: TextureFilter::Nearest,
                mag_filter: TextureFilter::Nearest,
                wrap_s: TextureWrap::ClampToEdge,
                wrap_t: TextureWrap::ClampToEdge,
            },
        )
        .unwrap();

        // Pass 1: render red lower-left triangle over blue clear on 8x8 surface.
        gl.use_program(prog_s).unwrap();
        let vbo_tri = gl.upload_buffer(mem, 0x2_0000, tri.len(), 8).unwrap();
        gl.bind_buffer(vbo_tri).unwrap();
        gl.vertex_attrib_pointer(0, 2, 8, 0).unwrap();
        gl.enable_vertex_attrib_array(0, true).unwrap();
        gl.clear_color(0.0, 0.0, 1.0, 1.0);
        gl.clear().unwrap();
        gl.set_uniform_4f("u_color", [1.0, 0.0, 0.0, 1.0]).unwrap();
        gl.draw_arrays(DrawMode::Triangles, 0, 3).unwrap();

        // Copy 8x8 surface into texture via CopyTexSubImage2d.
        gl.dispatch_command(
            mem,
            &GlesCommand::CopyTexSubImage2d {
                texture: tex,
                level: 0,
                xoffset: 0,
                yoffset: 0,
                x: 0,
                y: 0,
                width: 8,
                height: 8,
            },
        )
        .unwrap();
        assert!(
            gl.compressed_tex_sub_image_2d(mem, tex, 0, 0, 0, 4, 4, 0xDEAD, 0x2_3000, 16)
                .is_err()
        );
        let _ = gl.get_error();

        // Pass 2: clear to green, then sample the copied texture across full 8x8 quad.
        gl.clear_color(0.0, 1.0, 0.0, 1.0);
        gl.clear().unwrap();
        gl.use_program(prog_t).unwrap();
        gl.set_uniform_1i("u_tex", 0).unwrap();
        gl.set_active_texture(0).unwrap();
        gl.bind_texture(Some(tex)).unwrap();
        let vbo_q = gl.upload_buffer(mem, 0x2_1000, quad_uv.len(), 16).unwrap();
        gl.bind_buffer(vbo_q).unwrap();
        gl.vertex_attrib_pointer(0, 2, 16, 0).unwrap();
        gl.enable_vertex_attrib_array(0, true).unwrap();
        gl.vertex_attrib_pointer(1, 2, 16, 8).unwrap();
        gl.enable_vertex_attrib_array(1, true).unwrap();
        gl.draw_arrays(DrawMode::Triangles, 0, 6).unwrap();

        let mut fb = vec![0u8; 8 * 8 * 4];
        gl.read_pixels_rgba8(mem, 0x3_0000, 8, 8).unwrap();
        mem.read(0x3_0000, &mut fb).unwrap();

        gl.dispatch_egl_command(&EglCommand::Terminate { display })
            .unwrap();
        assert_eq!(
            gl.dispatch_egl_command(&EglCommand::GetCurrentContext)
                .unwrap(),
            EglCommandResult::OptionalHandle(None)
        );
        fb
    };

    let mut sw_mem = GuestMemory::new();
    let mut sw = GuestGlesContext::new();
    let sw_fb = run(&mut sw, &mut sw_mem, false);
    assert_eq!(pixel_at(&sw_fb, 8, 1, 1), [255, 0, 0, 255]);
    assert_eq!(pixel_at(&sw_fb, 8, 6, 6), [0, 0, 255, 255]);

    if probe_angle().is_ok() {
        let mut gpu_mem = GuestMemory::new();
        let mut gpu = GuestGlesContext::new();
        let gpu_fb = run(&mut gpu, &mut gpu_mem, true);
        assert_eq!(gpu_fb, sw_fb);
    }
}

#[test]
fn wave14_event_pump_and_bmp_ppm_capture_parity() {
    let _angle_guard = lock_angle_test();

    // 1. Pure-Rust BMP (3x2 padded to 12-byte rows) and PPM (top-down P6) unit verification.
    let img_3x2: [u8; 24] = [
        // Bottom row (y=0 in GL): R, G, B
        255, 0, 0, 255, 0, 255, 0, 255, 0, 0, 255, 255, // Top row (y=1 in GL): Y, C, W
        255, 255, 0, 255, 0, 255, 255, 255, 255, 255, 255, 255,
    ];
    let bmp = encode_framebuffer_bmp(3, 2, &img_3x2).unwrap();
    assert_eq!(&bmp[0..2], b"BM");
    assert_eq!(bmp.len(), 54 + 12 * 2);
    // Bottom-left pixel (0,0) in BGR is (0, 0, 255) = red; row ends with 3 zero pad bytes.
    assert_eq!(&bmp[54..66], &[0, 0, 255, 0, 255, 0, 255, 0, 0, 0, 0, 0]);
    assert_eq!(
        &bmp[66..78],
        &[0, 255, 255, 255, 255, 0, 255, 255, 255, 0, 0, 0]
    );
    let ppm = encode_framebuffer_ppm(3, 2, &img_3x2).unwrap();
    let hdr = b"P6\n3 2\n255\n";
    assert!(ppm.starts_with(hdr));
    // Top row first in PPM: Y, C, W, then bottom row: R, G, B.
    assert_eq!(
        &ppm[hdr.len()..],
        &[
            255, 255, 0, 0, 255, 255, 255, 255, 255, 255, 0, 0, 0, 255, 0, 0, 0, 255
        ]
    );
    assert!(matches!(
        encode_framebuffer_bmp(3, 2, &[0u8; 4]),
        Err(GlesError::InvalidDimensions { .. })
    ));

    // 2. Write BMP/PPM snapshot from rendered software 8x8 frame.
    let tri = f32s_to_bytes(&[-1.0, -1.0, 1.0, -1.0, -1.0, 1.0]);
    let bmp_path = std::env::temp_dir().join(format!("a64_wave14_test_{}.bmp", std::process::id()));
    let ppm_path = std::env::temp_dir().join(format!("a64_wave14_test_{}.ppm", std::process::id()));

    let draw_and_capture =
        |gl: &mut GuestGlesContext, mem: &mut GuestMemory| -> (Vec<u8>, Vec<u8>) {
            mem.map(0x2_0000, tri.len(), Perms::READ, &tri).unwrap();
            setup_basic_program(gl, mem);
            let vbo = gl.upload_buffer(mem, 0x2_0000, tri.len(), 8).unwrap();
            gl.bind_buffer(vbo).unwrap();
            gl.vertex_attrib_pointer(0, 2, 8, 0).unwrap();
            gl.enable_vertex_attrib_array(0, true).unwrap();
            gl.clear_color(0.0, 0.0, 1.0, 1.0);
            gl.clear().unwrap();
            gl.set_uniform_4f("u_color", [1.0, 0.0, 0.0, 1.0]).unwrap();
            gl.draw_arrays(DrawMode::Triangles, 0, 3).unwrap();
            gl.write_framebuffer_bmp(&bmp_path, 8, 8).unwrap();
            gl.write_framebuffer_ppm(&ppm_path, 8, 8).unwrap();
            let b = std::fs::read(&bmp_path).unwrap();
            let p = std::fs::read(&ppm_path).unwrap();
            let _ = std::fs::remove_file(&bmp_path);
            let _ = std::fs::remove_file(&ppm_path);
            (b, p)
        };

    let mut sw = GuestGlesContext::new();
    assert!(matches!(
        sw.write_framebuffer_bmp(&bmp_path, 8, 8),
        Err(GlesError::NoSurface)
    ));
    sw.create_surface(8, 8).unwrap();
    let mut sw_mem = GuestMemory::new();
    let (sw_bmp, sw_ppm) = draw_and_capture(&mut sw, &mut sw_mem);
    assert_eq!(sw_bmp.len(), 54 + 24 * 8);
    assert_eq!(&sw_bmp[54..57], &[0, 0, 255]); // (0,0) red in BGR

    // 3. Hidden Win32 HWND event pump + live Intel UHD 620 ANGLE D3D11 capture parity (no popup!).
    if probe_angle().is_ok() {
        let mut gpu = GuestGlesContext::new();
        gpu.try_enable_angle().unwrap();
        gpu.create_hidden_window_surface(8, 8).unwrap();
        assert_eq!(gpu.angle_window_is_hidden(), Some(true));

        let lp = |x: i16, y: i16| -> isize {
            ((y as u16 as usize) << 16 | (x as u16 as usize)) as isize
        };
        gpu.post_window_message(0x0201, 1, lp(5, 3)).unwrap(); // WM_LBUTTONDOWN
        gpu.post_window_message(0x0200, 1, lp(6, 4)).unwrap(); // WM_MOUSEMOVE w/ MK_LBUTTON
        gpu.post_window_message(0x0202, 0, lp(7, 5)).unwrap(); // WM_LBUTTONUP
        gpu.post_window_message(0x0100, 0x41, 0).unwrap(); // WM_KEYDOWN 'A'
        gpu.post_window_message(0x0101, 0x41, 0).unwrap(); // WM_KEYUP 'A'
        gpu.post_window_message(0x0010, 0, 0).unwrap(); // WM_CLOSE

        let mut queue = InputEventQueue::new(16).unwrap();
        let pumped = gpu.pump_window_events(&mut queue).unwrap();
        // 6 posted messages plus the initial WM_SIZE emitted by CreateWindowExW.
        assert!(pumped >= 6, "pumped={pumped}");
        assert_eq!(gpu.take_window_pending_size(), Some((8, 8)));
        assert!(gpu.close_requested());
        gpu.reset_close_requested();
        assert!(!gpu.close_requested());
        assert_eq!(queue.len(), 5);
        assert!(matches!(
            queue.poll(),
            Some(InputEvent::Touch {
                action: TouchAction::Down,
                x,
                y,
                ..
            }) if x == 5.0 && y == 3.0
        ));
        assert!(matches!(
            queue.poll(),
            Some(InputEvent::Touch {
                action: TouchAction::Move,
                x,
                y,
                ..
            }) if x == 6.0 && y == 4.0
        ));
        assert!(matches!(
            queue.poll(),
            Some(InputEvent::Touch {
                action: TouchAction::Up,
                x,
                y,
                ..
            }) if x == 7.0 && y == 5.0
        ));
        assert!(matches!(
            queue.poll(),
            Some(InputEvent::Key {
                action: KeyAction::Down,
                key_code: 0x41,
                ..
            })
        ));
        assert!(matches!(
            queue.poll(),
            Some(InputEvent::Key {
                action: KeyAction::Up,
                key_code: 0x41,
                ..
            })
        ));

        let mut gpu_mem = GuestMemory::new();
        let (gpu_bmp, gpu_ppm) = draw_and_capture(&mut gpu, &mut gpu_mem);
        assert_eq!(gpu_bmp, sw_bmp);
        assert_eq!(gpu_ppm, sw_ppm);
    }
}

#[test]
fn wave15_ui_2d_helpers_and_present_rgba8_frame_parity() {
    let _angle_guard = lock_angle_test();
    let (w, h) = (32u32, 24u32);
    let mut canvas = vec![0u8; (w * h * 4) as usize];
    let bg = [24u8, 32, 48, 255];
    fill_rect_rgba8(&mut canvas, w, h, 0, 0, w, h, bg);
    // Top-left red rect + semi-transparent green overlap + white border + "HI!" text.
    fill_rect_rgba8(&mut canvas, w, h, 2, 2, 8, 6, [255, 0, 0, 255]);
    fill_rect_rgba8(&mut canvas, w, h, 6, 4, 4, 4, [0, 255, 0, 128]);
    stroke_rect_rgba8(&mut canvas, w, h, 0, 0, w, h, 1, [255, 255, 255, 255]);
    draw_text_rgba8(&mut canvas, w, h, 12, 8, 1, "HI!", [255, 255, 255, 255]);
    // Safe clipping checks (must never panic).
    fill_rect_rgba8(&mut canvas, w, h, -10, -10, 5, 5, [255, 0, 255, 255]);
    draw_text_rgba8(&mut canvas, w, h, -8, -8, 1, "CLIP", [255, 255, 0, 255]);

    // Verify top-down buffer wrote border, red rect, alpha blend, and glyph pixels.
    let top_px = |x: u32, y: u32| -> [u8; 4] {
        let o = ((y * w + x) * 4) as usize;
        [canvas[o], canvas[o + 1], canvas[o + 2], canvas[o + 3]]
    };
    assert_eq!(top_px(0, 0), [255, 255, 255, 255]);
    assert_eq!(top_px(4, 3), [255, 0, 0, 255]);
    assert_eq!(top_px(7, 5)[0], 127); // ~50% red blended with 50% green
    assert_eq!(top_px(7, 5)[1], 128);
    assert_eq!(top_px(12, 8), [255, 255, 255, 255]); // top-left pixel of 'H'

    let render_and_read = |gl: &mut GuestGlesContext| -> Vec<u8> {
        assert!(matches!(
            gl.render_rgba8_frame(&[0u8; 4], w, h),
            Err(GlesError::InvalidDimensions { .. })
        ));
        let mut mem = GuestMemory::new();
        mem.map(0x3_0000, canvas.len(), Perms::READ_WRITE, &[])
            .unwrap();
        gl.render_rgba8_frame(&canvas, w, h).unwrap();
        let mut fb = vec![0u8; canvas.len()];
        gl.read_pixels_rgba8(&mut mem, 0x3_0000, w, h).unwrap();
        mem.read(0x3_0000, &mut fb).unwrap();
        fb
    };

    let mut sw = GuestGlesContext::new();
    sw.create_surface(w, h).unwrap();
    let sw_fb = render_and_read(&mut sw);
    // Right-side-up check: top-down (4, 3) lands at GL bottom-up y = 24 - 1 - 3 = 20.
    assert_eq!(pixel_at(&sw_fb, w, 4, 20), [255, 0, 0, 255]);
    // Bottom-left interior (4, 3) in GL stays dark slate background.
    assert_eq!(pixel_at(&sw_fb, w, 4, 3), bg);
    assert_eq!(pixel_at(&sw_fb, w, 0, 0), [255, 255, 255, 255]);
    let sw_bmp = encode_framebuffer_bmp(w, h, &sw_fb).unwrap();

    if probe_angle().is_ok() {
        let mut gpu = GuestGlesContext::new();
        gpu.try_enable_angle().unwrap();
        gpu.create_hidden_window_surface(w, h).unwrap();
        assert_eq!(gpu.angle_window_is_hidden(), Some(true));
        let gpu_fb = render_and_read(&mut gpu);
        assert_eq!(gpu_fb, sw_fb);
        let gpu_bmp = encode_framebuffer_bmp(w, h, &gpu_fb).unwrap();
        assert_eq!(gpu_bmp, sw_bmp);
        // Full present_rgba8_frame (draw + eglSwapBuffers) on hidden Win32 HWND.
        gpu.present_rgba8_frame(&canvas, w, h).unwrap();
    }
}

#[test]
fn wave16_ui_boxes_and_handle_window_resize_parity() {
    let _angle_guard = lock_angle_test();
    let clear = [18u8, 22, 34, 255];
    let make_scene = |w: u32, h: u32| -> Vec<u8> {
        let boxes = [
            UiBox {
                x: 4,
                y: 4,
                w: (w as i32) - 8,
                h: 12,
                bg_rgba: [28, 52, 92, 255],
                border_rgba: [96, 200, 255, 255],
                label: "ROBLOX".to_owned(),
                text_rgba: [255, 255, 255, 255],
            },
            UiBox {
                x: 8,
                y: (h as i32) - 16,
                w: (w as i32) - 16,
                h: 12,
                bg_rgba: [32, 140, 72, 255],
                border_rgba: [255, 255, 255, 255],
                label: "PLAY".to_owned(),
                text_rgba: [255, 255, 255, 255],
            },
            // Clipping & zero-size safety boxes.
            UiBox {
                x: -10,
                y: -10,
                w: 8,
                h: 8,
                bg_rgba: [255, 0, 255, 255],
                border_rgba: [255, 255, 0, 255],
                label: "CLIP".to_owned(),
                text_rgba: [255, 255, 255, 255],
            },
            UiBox {
                x: 0,
                y: 0,
                w: 0,
                h: 10,
                bg_rgba: [255, 0, 0, 255],
                border_rgba: [255, 0, 0, 255],
                label: String::new(),
                text_rgba: [255, 255, 255, 255],
            },
        ];
        let mut buf = vec![0u8; (w * h * 4) as usize];
        render_ui_boxes_rgba8(&mut buf, w, h, clear, &boxes);
        buf
    };

    let scene_64x48 = make_scene(64, 48);
    let scene_48x32 = make_scene(48, 32);
    // Verify top-down header border pixel at (4, 4) and at least one white glyph pixel in "ROBLOX".
    let top_px = |buf: &[u8], w: u32, x: u32, y: u32| -> [u8; 4] {
        let o = ((y * w + x) * 4) as usize;
        [buf[o], buf[o + 1], buf[o + 2], buf[o + 3]]
    };
    assert_eq!(top_px(&scene_64x48, 64, 0, 0), clear);
    assert_eq!(top_px(&scene_64x48, 64, 4, 4), [96, 200, 255, 255]);
    assert_eq!(top_px(&scene_64x48, 64, 8, 32), [255, 255, 255, 255]);
    let has_label_px = (6..14u32)
        .any(|y| (10..54u32).any(|x| top_px(&scene_64x48, 64, x, y) == [255, 255, 255, 255]));
    assert!(has_label_px, "expected white 5x7 glyph pixels in header");

    let render_read = |gl: &mut GuestGlesContext, buf: &[u8], w: u32, h: u32| -> Vec<u8> {
        let mut mem = GuestMemory::new();
        mem.map(0x3_0000, buf.len(), Perms::READ_WRITE, &[])
            .unwrap();
        gl.render_rgba8_frame(buf, w, h).unwrap();
        let mut fb = vec![0u8; buf.len()];
        gl.read_pixels_rgba8(&mut mem, 0x3_0000, w, h).unwrap();
        mem.read(0x3_0000, &mut fb).unwrap();
        fb
    };

    let mut sw = GuestGlesContext::new();
    sw.create_surface(64, 48).unwrap();
    let sw_64 = render_read(&mut sw, &scene_64x48, 64, 48);
    let sw_64_bmp = encode_framebuffer_bmp(64, 48, &sw_64).unwrap();
    sw.create_surface(48, 32).unwrap();
    let sw_48 = render_read(&mut sw, &scene_48x32, 48, 32);
    let sw_48_bmp = encode_framebuffer_bmp(48, 32, &sw_48).unwrap();

    if probe_angle().is_ok() {
        let mut gpu = GuestGlesContext::new();
        gpu.try_enable_angle().unwrap();
        gpu.create_hidden_window_surface(64, 48).unwrap();
        assert_eq!(gpu.angle_window_is_hidden(), Some(true));
        let mut q = InputEventQueue::new(16).unwrap();
        let _ = gpu.pump_window_events(&mut q).unwrap();
        assert_eq!(gpu.handle_window_resize().unwrap(), Some((64, 48)));
        assert_eq!(gpu.handle_window_resize().unwrap(), None);

        let gpu_64 = render_read(&mut gpu, &scene_64x48, 64, 48);
        assert_eq!(gpu_64, sw_64);
        assert_eq!(encode_framebuffer_bmp(64, 48, &gpu_64).unwrap(), sw_64_bmp);

        // Post real WM_SIZE (48x32) to hidden HWND -> handle_window_resize updates surface + viewport.
        let lp = ((32u32 as usize) << 16 | 48u32 as usize) as isize;
        gpu.post_window_message(0x0005, 0, lp).unwrap();
        let _ = gpu.pump_window_events(&mut q).unwrap();
        assert_eq!(gpu.handle_window_resize().unwrap(), Some((48, 32)));
        assert_eq!(gpu.surface_dimensions(), Some((48, 32)));
        assert_eq!(gpu.angle_window_is_hidden(), Some(true));
        assert_eq!(gpu.handle_window_resize().unwrap(), None);

        let gpu_48 = render_read(&mut gpu, &scene_48x32, 48, 32);
        assert_eq!(gpu_48, sw_48);
        assert_eq!(encode_framebuffer_bmp(48, 32, &gpu_48).unwrap(), sw_48_bmp);
        gpu.present_rgba8_frame(&scene_48x32, 48, 32).unwrap();
    }
}

#[test]
fn wave17_apk_run_ui_headless_bmp_smoke() {
    let apk_path = Path::new(r"c:\Users\Admin\Downloads\Roblox-Silicate-2.750.2046-arm64.apk");
    if !apk_path.is_file() {
        return;
    }
    let bmp_path = std::env::temp_dir().join(format!("a64_wave17_ui_{}.bmp", std::process::id()));
    let _ = std::fs::remove_file(&bmp_path);
    let bin = env!("CARGO_BIN_EXE_a64_runtime");
    let out = std::process::Command::new(bin)
        .args([
            "apk-run-ui",
            apk_path.to_str().unwrap(),
            bmp_path.to_str().unwrap(),
            "100000",
            "--headless",
        ])
        .output()
        .expect("spawn a64_runtime apk-run-ui");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "apk-run-ui failed: status={:?}\nstdout={stdout}\nstderr={stderr}",
        out.status
    );
    assert!(stdout.contains("package=com.roblox.client.silicate"));
    assert!(stdout.contains("headless=true"));
    let bmp = std::fs::read(&bmp_path).expect("read rendered BMP");
    let _ = std::fs::remove_file(&bmp_path);
    assert_eq!(&bmp[0..2], b"BM");
    assert_eq!(bmp.len(), 54 + 512 * 3 * 384);
}

#[test]
fn wave18_spinner_ring_and_apk_run_ui_parity() {
    let _angle_guard = lock_angle_test();
    let (w, h) = (48u32, 48u32);
    let bg = [18u8, 22, 34, 255];
    let track = [44u8, 62, 92, 255];
    let arc = [96u8, 220, 255, 255];
    let make_bg = || -> Vec<u8> {
        bg.iter()
            .copied()
            .cycle()
            .take((w * h * 4) as usize)
            .collect()
    };

    let mut phase0 = make_bg();
    draw_spinner_rgba8(&mut phase0, w, h, 24, 24, 12.0, 3.0, 0.0, track, arc);
    let mut phase_pi = make_bg();
    draw_spinner_rgba8(
        &mut phase_pi,
        w,
        h,
        24,
        24,
        12.0,
        3.0,
        std::f32::consts::PI,
        track,
        arc,
    );

    let count_px = |buf: &[u8], rgba: [u8; 4]| buf.chunks_exact(4).filter(|p| *p == rgba).count();
    assert!(count_px(&phase0, track) > 0, "expected track ring pixels");
    assert!(count_px(&phase0, arc) > 0, "expected sweep arc pixels");
    assert_ne!(phase0, phase_pi, "spinner phase must rotate sweep arc");

    // Clipping and invalid parameter guards must leave the canvas untouched/safe.
    let mut guarded = make_bg();
    draw_spinner_rgba8(&mut guarded, w, h, -4, -4, 0.0, 3.0, 0.0, track, arc);
    draw_spinner_rgba8(&mut guarded, w, h, 24, 24, f32::NAN, 3.0, 0.0, track, arc);
    draw_spinner_rgba8(&mut guarded, w, h, 24, 24, 12.0, -1.0, 0.0, track, arc);
    draw_spinner_rgba8(
        &mut guarded,
        w,
        h,
        24,
        24,
        12.0,
        3.0,
        f32::INFINITY,
        track,
        arc,
    );
    assert_eq!(guarded, make_bg());

    let mut clipped = make_bg();
    draw_spinner_rgba8(&mut clipped, w, h, -4, -4, 12.0, 3.0, 0.0, track, arc);
    assert!(count_px(&clipped, arc) > 0 || count_px(&clipped, track) > 0);

    let render_read = |gl: &mut GuestGlesContext, buf: &[u8]| -> Vec<u8> {
        let mut mem = GuestMemory::new();
        mem.map(0x4_0000, buf.len(), Perms::READ_WRITE, &[])
            .unwrap();
        gl.render_rgba8_frame(buf, w, h).unwrap();
        let mut fb = vec![0u8; buf.len()];
        gl.read_pixels_rgba8(&mut mem, 0x4_0000, w, h).unwrap();
        mem.read(0x4_0000, &mut fb).unwrap();
        fb
    };

    let mut sw = GuestGlesContext::new();
    sw.create_surface(w, h).unwrap();
    let sw_fb = render_read(&mut sw, &phase0);
    let sw_bmp = encode_framebuffer_bmp(w, h, &sw_fb).unwrap();

    if probe_angle().is_ok() {
        let mut gpu = GuestGlesContext::new();
        gpu.try_enable_angle().unwrap();
        gpu.create_hidden_window_surface(w, h).unwrap();
        assert_eq!(gpu.angle_window_is_hidden(), Some(true));
        let gpu_fb = render_read(&mut gpu, &phase0);
        assert_eq!(gpu_fb, sw_fb);
        assert_eq!(encode_framebuffer_bmp(w, h, &gpu_fb).unwrap(), sw_bmp);
        gpu.present_rgba8_frame(&phase0, w, h).unwrap();
    }
}

#[test]
fn wave19_window_resize_clamps_narrow_and_oversized_dimensions() {
    let _angle_guard = lock_angle_test();
    // Pipe '|' glyph must render distinct from unknown '?' glyph.
    let mut pipe_buf = vec![0u8; 16 * 12 * 4];
    let mut qmark_buf = vec![0u8; 16 * 12 * 4];
    draw_text_rgba8(&mut pipe_buf, 16, 12, 2, 2, 1, "|", [255, 255, 255, 255]);
    draw_text_rgba8(&mut qmark_buf, 16, 12, 2, 2, 1, "?", [255, 255, 255, 255]);
    assert_ne!(pipe_buf, qmark_buf);
    assert!(
        pipe_buf
            .chunks_exact(4)
            .any(|px| px == [255, 255, 255, 255])
    );

    if probe_angle().is_err() {
        return;
    }
    let mut gpu = GuestGlesContext::new();
    gpu.try_enable_angle().unwrap();
    gpu.create_hidden_window_surface(64, 48).unwrap();
    let mut q = InputEventQueue::new(16).unwrap();
    let _ = gpu.pump_window_events(&mut q).unwrap();
    let _ = gpu.handle_window_resize().unwrap();

    // Narrow WM_SIZE on hidden WS_POPUP window.
    let narrow_lp = ((40usize) << 16 | 16usize) as isize;
    gpu.post_window_message(0x0005, 0, narrow_lp).unwrap();
    let _ = gpu.pump_window_events(&mut q).unwrap();
    let (nw, nh) = gpu.handle_window_resize().unwrap().expect("narrow resize");
    assert!((16..=512).contains(&nw));
    assert_eq!(nh, 40);
    assert_eq!(gpu.surface_dimensions(), Some((nw, nh)));

    // Oversized WM_SIZE (900x700) must clamp cleanly to MAX_SURFACE_DIM (512x512).
    let huge_lp = ((700usize) << 16 | 900usize) as isize;
    gpu.post_window_message(0x0005, 0, huge_lp).unwrap();
    let _ = gpu.pump_window_events(&mut q).unwrap();
    let (hw, hh) = gpu
        .handle_window_resize()
        .unwrap()
        .expect("oversized resize");
    assert_eq!((hw, hh), (512, 512));
    assert_eq!(gpu.surface_dimensions(), Some((512, 512)));

    // Visible WS_OVERLAPPEDWINDOW with narrow initial width (64x48, below Win32 titlebar
    // minimum track size) must adopt the OS-clamped client dimensions cleanly on creation
    // AND survive narrow/oversized WM_SIZE resizes without mismatch errors.
    gpu.create_visible_window_surface("a64_runtime narrow test", 64, 48)
        .unwrap();
    let (vw, vh) = gpu.surface_dimensions().expect("visible surface dims");
    assert!((64..=512).contains(&vw));
    assert!((1..=512).contains(&vh));
    let _ = gpu.pump_window_events(&mut q).unwrap();
    let _ = gpu.handle_window_resize().unwrap();
    gpu.post_window_message(0x0005, 0, narrow_lp).unwrap();
    let _ = gpu.pump_window_events(&mut q).unwrap();
    let (vnw, vnh) = gpu
        .handle_window_resize()
        .unwrap()
        .expect("visible narrow resize");
    assert!((16..=512).contains(&vnw));
    assert!((1..=512).contains(&vnh));
    assert_eq!(gpu.surface_dimensions(), Some((vnw, vnh)));
}

#[test]
fn wave20_win32_interactive_ui_event_pump_and_roblox_chromium_verification() {
    use a64_runtime::apk_exec_probe::{ApkUiController, build_probe_ui_scene, run_apk_probe};
    use a64_runtime::axml_layout::{InflatedNode, VISIBILITY_VISIBLE};

    // 1. Real Win32 HWND message pump (WM_LBUTTONDOWN, WM_KEYDOWN typing + VK_BACK, WM_SIZE, VK_ESCAPE)
    //    driving ApkUiController + ANGLE D3D11 framebuffer readback end-to-end.
    {
        let _angle_guard = lock_angle_test();
        let btn_apk = include_bytes!("../fixtures/portable_button/portable-button-taps-v2.apk");
        let mut ui = ApkUiController::boot(btn_apk.to_vec(), 8192, 320, 240).unwrap();
        assert_eq!(ui.report().ui_text.as_deref(), Some("0 · Chờ <tap>&"));

        if probe_angle().is_ok() {
            let mut gpu = GuestGlesContext::new();
            gpu.try_enable_angle().unwrap();
            gpu.create_hidden_window_surface(320, 240).unwrap();
            let mut q = InputEventQueue::new(32).unwrap();
            let _ = gpu.pump_window_events(&mut q).unwrap();
            let _ = gpu.handle_window_resize().unwrap();

            let mut frame0 = Vec::new();
            ui.render_frame(0.0, &mut frame0);
            gpu.render_rgba8_frame(&frame0, 320, 240).unwrap();

            // Find rendered Button box and post real Win32 WM_LBUTTONDOWN + WM_LBUTTONUP to HWND!
            let tap_box = ui
                .scene()
                .boxes
                .iter()
                .skip(1)
                .find(|b| b.bg_rgba == [34, 132, 74, 255])
                .cloned()
                .expect("rendered Button box");
            let cx = (tap_box.x + tap_box.w / 2) as u16 as usize;
            let cy = (tap_box.y + tap_box.h / 2) as u16 as usize;
            let click_lp = ((cy << 16) | cx) as isize;
            gpu.post_window_message(0x0201, 1, click_lp).unwrap(); // WM_LBUTTONDOWN
            gpu.post_window_message(0x0202, 0, click_lp).unwrap(); // WM_LBUTTONUP
            let _ = gpu.pump_window_events(&mut q).unwrap();
            let mut click_dispatched = false;
            while let Some(ev) = q.poll() {
                let step = ui.handle_event(ev).unwrap();
                click_dispatched |= step.vm_dispatched;
            }
            assert!(click_dispatched, "Win32 click must dispatch into live Vm");
            assert!(
                ui.report()
                    .ui_text
                    .as_deref()
                    .is_some_and(|t| t.starts_with("1 ")),
                "expected tap count 1 in live Vm, got {:?}",
                ui.report().ui_text
            );

            // Post real Win32 WM_SIZE (280x200) -> resize surface & UI controller -> GPU vs SW parity!
            let size_lp = ((200usize << 16) | 280usize) as isize;
            gpu.post_window_message(0x0005, 0, size_lp).unwrap();
            let _ = gpu.pump_window_events(&mut q).unwrap();
            let (nw, nh) = gpu.handle_window_resize().unwrap().expect("WM_SIZE 280x200");
            assert_eq!((nw, nh), (280, 200));
            ui.resize(nw, nh);
            let mut resized_frame = Vec::new();
            ui.render_frame(0.5, &mut resized_frame);
            gpu.render_rgba8_frame(&resized_frame, nw, nh).unwrap();

            let mut mem = GuestMemory::new();
            mem.map(0x8_0000, resized_frame.len(), Perms::READ_WRITE, &[])
                .unwrap();
            gpu.read_pixels_rgba8(&mut mem, 0x8_0000, nw, nh).unwrap();
            let mut gpu_fb = vec![0u8; resized_frame.len()];
            mem.read(0x8_0000, &mut gpu_fb).unwrap();

            let mut sw = GuestGlesContext::new();
            sw.create_surface(nw, nh).unwrap();
            sw.render_rgba8_frame(&resized_frame, nw, nh).unwrap();
            sw.read_pixels_rgba8(&mut mem, 0x8_0000, nw, nh).unwrap();
            let mut sw_fb = vec![0u8; resized_frame.len()];
            mem.read(0x8_0000, &mut sw_fb).unwrap();
            assert_eq!(gpu_fb, sw_fb);

            // Verify Win32 WM_CHAR ASCII (< 0x80), Vietnamese Unicode ('ờ' = 0x1EDD),
            // and UTF-16 surrogate pair (0xD83D + 0xDE00 = U+1F600) delivery without loss or duplication!
            gpu.post_window_message(0x0102, b'/' as usize, 0).unwrap();
            gpu.post_window_message(0x0102, 0x1EDD, 0).unwrap();
            gpu.post_window_message(0x0102, 0xD83D, 0).unwrap();
            gpu.post_window_message(0x0102, 0xDE00, 0).unwrap();
            let _ = gpu.pump_window_events(&mut q).unwrap();
            let mut chars = Vec::new();
            while let Some(ev) = q.poll() {
                if let a64_runtime::guest_gles_bridge::InputEvent::Key {
                    unicode_char,
                    ..
                } = ev
                {
                    chars.push(unicode_char);
                }
            }
            assert_eq!(chars, vec![u32::from(b'/'), 0x1EDD, 0x1F600]);

            // Post real Win32 WM_KEYDOWN VK_ESCAPE (0x1B) -> clean exit signal!
            gpu.post_window_message(0x0100, 0x1B, 0).unwrap();
            let _ = gpu.pump_window_events(&mut q).unwrap();
            let mut saw_exit = false;
            while let Some(ev) = q.poll() {
                saw_exit |= ui.handle_event(ev).unwrap().exit_requested;
            }
            assert!(saw_exit, "VK_ESCAPE must request UI loop exit");
        }
    }

    // 2. Real Roblox-Silicate post-onResume verification (zero duplicate Loading subtree
    //    and main ImageView splash canvas taller than compact bottom LoadingBar!).
    let roblox_path = Path::new(r"c:\Users\Admin\Downloads\Roblox-Silicate-2.750.2046-arm64.apk");
    if roblox_path.is_file() {
        let bytes = std::fs::read(roblox_path).unwrap();
        let rep = run_apk_probe(&bytes, 600_000).unwrap();
        assert!(
            rep.stop.is_none(),
            "Roblox stopped during onCreate/onStart/onResume: {:?}",
            rep.stop
        );
        let tree = rep.ui_tree.as_ref().expect("Roblox ui_tree");
        fn count_loading_nodes(n: &InflatedNode) -> usize {
            usize::from(n.text.as_deref() == Some("Loading"))
                + n.children.iter().map(count_loading_nodes).sum::<usize>()
        }
        assert_eq!(
            count_loading_nodes(tree),
            1,
            "Loading node must appear exactly once in Roblox ui_tree"
        );
        let scene = build_probe_ui_scene(&rep, 512, 384);
        let splash_img = scene
            .boxes
            .iter()
            .find(|b| b.label == "ImageView")
            .expect("Roblox splash ImageView");
        let loading_boxes: Vec<_> = scene
            .boxes
            .iter()
            .filter(|b| b.label == "Loading")
            .collect();
        let dot1_boxes: Vec<_> = scene
            .boxes
            .iter()
            .filter(|b| b.label == "dotImage1")
            .collect();
        assert_eq!(loading_boxes.len(), 1, "boxes={:?}", scene.boxes);
        assert_eq!(dot1_boxes.len(), 1, "boxes={:?}", scene.boxes);
        assert_eq!(
            loading_boxes[0].y, dot1_boxes[0].y,
            "Loading and dotImage1 must share one horizontal LoadingBar row"
        );
        assert!(
            splash_img.h > 200 && loading_boxes[0].h <= 60,
            "expected large splash ImageView above compact LoadingBar: img={splash_img:?} loading={:?}",
            loading_boxes[0]
        );
    }

    // 3. Real F-Droid Chromium post-onResume verification (GONE views filtered, top omnibox +
    //    full browser content viewport, and live interactive omnibox typing/Enter/Backspace into
    //    UrlBarApi26 executing real TextWatchers with zero Vm stops!).
    let chrome_path =
        Path::new(r"c:\Users\Admin\Downloads\org.chromium.chrome.fdroid_819506004.apk");
    if chrome_path.is_file() {
        let bytes = std::fs::read(chrome_path).unwrap();
        let mut ui = ApkUiController::boot(bytes, 300_000, 512, 384).unwrap();
        assert!(
            ui.report().stop.is_none(),
            "Chromium stopped during onCreate/onStart/onResume: {:?}",
            ui.report().stop
        );
        assert_eq!(ui.report().layout_id, Some(0x7f0e_0171));
        assert!(
            !ui.report()
                .ui_text
                .as_deref()
                .unwrap_or("")
                .contains("AI Mode"),
            "GONE AI Mode text leaked into ui_text: {:?}",
            ui.report().ui_text
        );
        let tree = ui.report().ui_tree.as_ref().expect("Chromium ui_tree");
        assert_eq!(
            tree.tag,
            "org.chromium.ui.edge_to_edge.layout.EdgeToEdgeBaseLayout"
        );
        assert_eq!(tree.visibility, VISIBILITY_VISIBLE);

        let labels: Vec<String> = ui.scene().boxes.iter().map(|b| b.label.clone()).collect();
        for forbidden in [
            "ar_view_holder",
            "capture_overlay",
            "action_bar_black_background",
            "omnibox_back_button",
            "location_bar_attachments",
            "AI Mode",
            "navigate_button",
        ] {
            assert!(
                !labels.iter().any(|l| l.eq_ignore_ascii_case(forbidden)),
                "GONE view {forbidden:?} leaked into Chromium rendered boxes: {labels:?}"
            );
        }
        let url_box = ui
            .scene()
            .boxes
            .iter()
            .find(|b| b.label == "Search or type URL")
            .cloned()
            .unwrap_or_else(|| {
                panic!("missing 'Search or type URL' omnibox hint in Chromium boxes: {labels:?}")
            });
        let comp_box = ui
            .scene()
            .boxes
            .iter()
            .find(|b| b.label == "compositor_view_holder")
            .cloned()
            .unwrap_or_else(|| {
                panic!("missing compositor_view_holder in Chromium boxes: {labels:?}")
            });
        assert!(
            url_box.y < comp_box.y && url_box.w >= 300 && comp_box.h >= 200,
            "expected top omnibox above main compositor viewport: url={url_box:?} comp={comp_box:?}"
        );

        // Live click url_bar + verify 2px focus ring & caret + type "example.org" + Enter + Backspace!
        let _ = ui
            .handle_event(a64_runtime::guest_gles_bridge::InputEvent::Touch {
                action: a64_runtime::guest_gles_bridge::TouchAction::Down,
                pointer_id: 0,
                x: (url_box.x + url_box.w / 2) as f32,
                y: (url_box.y + url_box.h / 2) as f32,
                timestamp_ns: 0,
            })
            .unwrap();
        assert!(
            ui.report().stop.is_none(),
            "clicking Chromium url_bar stopped Vm: {:?}",
            ui.report().stop
        );
        {
            let mut focused_fb = Vec::new();
            ui.render_frame(0.0, &mut focused_fb);
            let px = |x: i32, y: i32| -> [u8; 4] {
                let off = ((y as usize) * 512 + (x as usize)) * 4;
                focused_fb[off..off + 4].try_into().unwrap()
            };
            assert_eq!(px(url_box.x, url_box.y), [96, 238, 255, 255]);
            assert_eq!(px(url_box.x + 1, url_box.y + 1), [96, 238, 255, 255]);
            let mid_y = url_box.y + url_box.h / 2;
            assert!(
                (url_box.x + 3..url_box.x + url_box.w - 3)
                    .any(|cx| px(cx, mid_y) == [120, 246, 255, 255]),
                "focused Chromium UrlBarApi26 must render visible caret bar"
            );
        }
        let steps_before_typing = ui.report().executed_steps;
        for ch in "example.org".chars() {
            let step = ui
                .handle_event(a64_runtime::guest_gles_bridge::InputEvent::Key {
                    action: a64_runtime::guest_gles_bridge::KeyAction::Down,
                    key_code: ch.to_ascii_uppercase() as u32,
                    unicode_char: ch as u32,
                    repeat: false,
                    timestamp_ns: 0,
                })
                .unwrap();
            assert!(step.vm_dispatched);
            assert!(
                ui.report().stop.is_none(),
                "typing {ch:?} stopped Chromium Vm: {:?}",
                ui.report().stop
            );
        }
        assert!(
            ui.report().executed_steps > steps_before_typing + 50,
            "expected Chromium UrlBarApi26 TextWatchers to execute guest bytecode: before={steps_before_typing} after={}",
            ui.report().executed_steps
        );
        assert!(
            ui.scene().boxes.iter().any(|b| b.label == "example.org"),
            "live omnibox typing did not update Chromium url_bar box: {:?}",
            ui.scene()
                .boxes
                .iter()
                .map(|b| &b.label)
                .collect::<Vec<_>>()
        );
        // Submit (VK_RETURN = 0x0D) and rapid Backspace (0x08) past empty must restore hint & keep Vm healthy!
        let enter_out = ui
            .handle_event(a64_runtime::guest_gles_bridge::InputEvent::Key {
                action: a64_runtime::guest_gles_bridge::KeyAction::Down,
                key_code: 0x0D,
                unicode_char: 0,
                repeat: false,
                timestamp_ns: 0,
            })
            .unwrap();
        assert!(enter_out.vm_dispatched && ui.report().stop.is_none());
        for _ in 0..15 {
            let _ = ui
                .handle_event(a64_runtime::guest_gles_bridge::InputEvent::Key {
                    action: a64_runtime::guest_gles_bridge::KeyAction::Down,
                    key_code: 0x08,
                    unicode_char: 0,
                    repeat: false,
                    timestamp_ns: 0,
                })
                .unwrap();
        }
        assert!(ui.report().stop.is_none(), "stop={:?}", ui.report().stop);
        assert!(
            ui.scene()
                .boxes
                .iter()
                .any(|b| b.label == "Search or type URL"),
            "url_bar failed to restore 'Search or type URL' hint after 15x VK_BACK: {:?}",
            ui.scene()
                .boxes
                .iter()
                .map(|b| &b.label)
                .collect::<Vec<_>>()
        );
    }
}

#[cfg(all(target_os = "windows", target_arch = "x86_64"))]
#[test]
fn wave21_apk_run_ui_non_headless_child_process_e2e() {
    use a64_runtime::apk_exec_probe::ApkUiController;
    use std::ffi::{OsStr, c_void};
    use std::os::windows::ffi::OsStrExt;
    use std::time::{Duration, Instant};

    unsafe extern "system" {
        fn FindWindowW(class_name: *const u16, window_name: *const u16) -> *mut c_void;
        fn IsWindowVisible(hwnd: *mut c_void) -> i32;
        fn PostMessageW(hwnd: *mut c_void, msg: u32, wparam: usize, lparam: isize) -> i32;
    }

    let _angle_guard = lock_angle_test();
    if probe_angle().is_err() {
        return;
    }

    // Use a real interactive APK fixture (portable-button-taps-v2.apk) + build an interactive
    // EditText+Button coordinates reference via ApkUiController so we post exact cross-process
    // Win32 click, WM_CHAR typing, WM_SIZE resize, and VK_ESCAPE messages to the child HWND!
    let fixture_path = Path::new("fixtures/portable_button/portable-button-taps-v2.apk");
    let fixture_bytes = std::fs::read(fixture_path).expect("read portable-button-taps-v2.apk");
    let ref_ui = ApkUiController::boot(fixture_bytes, 8192, 512, 384).unwrap();
    let btn_box = ref_ui
        .scene()
        .boxes
        .iter()
        .skip(1)
        .find(|b| b.bg_rgba == [34, 132, 74, 255])
        .cloned()
        .expect("Button box in 512x384 scene");

    let bmp_path =
        std::env::temp_dir().join(format!("a64_wave21_live_ui_{}.bmp", std::process::id()));
    let _ = std::fs::remove_file(&bmp_path);

    let bin = env!("CARGO_BIN_EXE_a64_runtime");
    let mut child = std::process::Command::new(bin)
        .args([
            "apk-run-ui",
            fixture_path.to_str().unwrap(),
            bmp_path.to_str().unwrap(),
            "8192",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn non-headless a64_runtime apk-run-ui");
    let child_pid = child.id();

    let wnd_class: Vec<u16> = OsStr::new(&format!("A64GlesHiddenWnd_{child_pid}_1"))
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    // 1. Wait up to 10s for the child process to create its visible Win32 HWND & write initial 512x384 BMP.
    let start = Instant::now();
    let mut hwnd: *mut c_void = std::ptr::null_mut();
    while start.elapsed() < Duration::from_secs(10) {
        if let Ok(Some(status)) = child.try_wait() {
            let out = child.wait_with_output().unwrap();
            panic!(
                "non-headless apk-run-ui exited prematurely ({status:?}):\nstdout={}\nstderr={}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }
        let found = unsafe { FindWindowW(wnd_class.as_ptr(), std::ptr::null()) };
        if !found.is_null() && unsafe { IsWindowVisible(found) != 0 } && bmp_path.is_file() {
            if let Ok(initial_bmp) = std::fs::read(&bmp_path)
                && initial_bmp.len() == 54 + 512 * 3 * 384
            {
                hwnd = found;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    if hwnd.is_null() {
        let _ = child.kill();
        let out = child.wait_with_output().unwrap();
        let _ = std::fs::remove_file(&bmp_path);
        panic!(
            "timed out waiting for visible child HWND A64GlesHiddenWnd_{child_pid}_1:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let initial_bmp = std::fs::read(&bmp_path).expect("read initial 512x384 BMP");
    assert_eq!(&initial_bmp[0..2], b"BM");
    let init_w = i32::from_le_bytes(initial_bmp[18..22].try_into().unwrap());
    let init_h = i32::from_le_bytes(initial_bmp[22..26].try_into().unwrap());
    assert_eq!((init_w, init_h.abs()), (512, 384));

    // 2. Post cross-process Win32 click on the Button, WM_CHAR typing, and WM_SIZE (420x300)!
    let cx = (btn_box.x + btn_box.w / 2) as u16 as usize;
    let cy = (btn_box.y + btn_box.h / 2) as u16 as usize;
    let click_lp = ((cy << 16) | cx) as isize;
    assert_ne!(unsafe { PostMessageW(hwnd, 0x0201, 1, click_lp) }, 0); // WM_LBUTTONDOWN
    assert_ne!(unsafe { PostMessageW(hwnd, 0x0202, 0, click_lp) }, 0); // WM_LBUTTONUP
    for ch in ['a', '6', '4'] {
        assert_ne!(unsafe { PostMessageW(hwnd, 0x0102, ch as usize, 0) }, 0); // WM_CHAR
    }
    let resize_lp = ((300usize << 16) | 420usize) as isize;
    assert_ne!(unsafe { PostMessageW(hwnd, 0x0005, 0, resize_lp) }, 0); // WM_SIZE 420x300

    // Allow child event loop a few 16ms ticks to pump click + resize + swap buffers, then send VK_ESCAPE.
    std::thread::sleep(Duration::from_millis(120));
    assert_ne!(unsafe { PostMessageW(hwnd, 0x0100, 0x1B, 0) }, 0); // WM_KEYDOWN VK_ESCAPE

    // 3. Verify clean shutdown with exit_code == 0 within 10s!
    let exit_deadline = Instant::now();
    let mut exited = false;
    while exit_deadline.elapsed() < Duration::from_secs(10) {
        if let Ok(Some(_)) = child.try_wait() {
            exited = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    if !exited {
        let _ = child.kill();
    }
    let out = child.wait_with_output().expect("collect child output");
    let final_bmp = std::fs::read(&bmp_path).unwrap_or_default();
    let _ = std::fs::remove_file(&bmp_path);

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        exited && out.status.code() == Some(0),
        "non-headless apk-run-ui did not exit cleanly with code 0 (exited={exited}, status={:?}):\nstdout={stdout}\nstderr={stderr}",
        out.status
    );
    assert!(
        stdout.contains("package=com.example.portablebutton"),
        "unexpected stdout: {stdout}"
    );
    assert!(
        !stdout.contains("headless=true"),
        "must run non-headless path: {stdout}"
    );

    // 4. Verify final on-exit BMP reflects BOTH the live 420x300 WM_SIZE resize AND the
    //    cross-process WM_LBUTTONDOWN/WM_LBUTTONUP Dalvik OnClickListener dispatch!
    assert_eq!(&final_bmp[0..2], b"BM");
    let fin_w = i32::from_le_bytes(final_bmp[18..22].try_into().unwrap());
    let fin_h = i32::from_le_bytes(final_bmp[22..26].try_into().unwrap()).abs();
    let row_stride = (420 * 3 + 3) & !3;
    assert_eq!((fin_w, fin_h), (420, 300));
    assert_eq!(final_bmp.len(), 54 + (row_stride * 300) as usize);

    let mut unclicked_ref = ApkUiController::boot(
        std::fs::read(fixture_path).expect("re-read portable-button-taps-v2.apk"),
        8192,
        512,
        384,
    )
    .unwrap();
    unclicked_ref.resize(420, 300);
    let mut unclicked_rgba = Vec::new();
    unclicked_ref.render_frame(0.0, &mut unclicked_rgba);

    let mut clicked_ref = ApkUiController::boot(
        std::fs::read(fixture_path).expect("re-read portable-button-taps-v2.apk"),
        8192,
        512,
        384,
    )
    .unwrap();
    let click_step = clicked_ref
        .handle_event(a64_runtime::guest_gles_bridge::InputEvent::Touch {
            action: a64_runtime::guest_gles_bridge::TouchAction::Down,
            pointer_id: 0,
            x: (btn_box.x + btn_box.w / 2) as f32,
            y: (btn_box.y + btn_box.h / 2) as f32,
            timestamp_ns: 0,
        })
        .unwrap();
    assert!(click_step.vm_dispatched);
    clicked_ref.resize(420, 300);
    let mut clicked_rgba = Vec::new();
    clicked_ref.render_frame(0.0, &mut clicked_rgba);

    // Compare BMP top-half UI widget pixels (excluding top-right spinner animation corner)
    // against unclicked vs clicked 420x300 references.
    let bmp_rgb = |x: usize, y: usize| -> [u8; 3] {
        let bmp_row = 299 - y;
        let off = 54 + bmp_row * (row_stride as usize) + x * 3;
        [final_bmp[off + 2], final_bmp[off + 1], final_bmp[off]]
    };
    let mut diff_vs_unclicked = 0usize;
    let mut diff_vs_clicked = 0usize;
    for y in 44..260usize {
        for x in 12..408usize {
            let got = bmp_rgb(x, y);
            let off = (y * 420 + x) * 4;
            let u = &unclicked_rgba[off..off + 3];
            let c = &clicked_rgba[off..off + 3];
            if got.iter().zip(u).any(|(&a, &b)| a.abs_diff(b) > 4) {
                diff_vs_unclicked += 1;
            }
            if got.iter().zip(c).any(|(&a, &b)| a.abs_diff(b) > 4) {
                diff_vs_clicked += 1;
            }
        }
    }
    assert!(
        diff_vs_unclicked >= 30,
        "child-process BMP did not reflect cross-process button click (diff_vs_unclicked={diff_vs_unclicked})"
    );
    assert_eq!(
        diff_vs_clicked, 0,
        "child-process BMP diverged from clicked 420x300 reference (diff_vs_clicked={diff_vs_clicked})"
    );
}
