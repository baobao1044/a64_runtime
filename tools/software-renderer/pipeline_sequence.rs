//! Fixed two-pass software renderbuffer test with distinct READ/DRAW bindings.

use super::guest_gles_bridge::{
    FramebufferAttachment, FramebufferTarget, GuestGlesContext, GlesCommand, RenderBackendKind,
    RenderbufferFormat, TextureFilter,
};
use super::guest_mem::{GuestMemory, Perms};

fn pixels(labels: &[u8]) -> Vec<u8> {
    labels
        .iter()
        .flat_map(|&c| match c {
            b'.' => [0, 0, 0, 255],
            b'_' => [0, 255, 255, 255],
            b'A' => [18, 62, 121, 0],
            b'B' => [22, 77, 132, 40],
            b'C' => [33, 80, 143, 89],
            b'D' => [42, 95, 151, 128],
            b'E' => [55, 103, 165, 202],
            b'F' => [66, 119, 179, 255],
            _ => panic!("bad fixture label"),
        })
        .collect()
}

fn read_equals(
    gl: &mut GuestGlesContext,
    mem: &mut GuestMemory,
    width: u32,
    height: u32,
    labels: &[u8],
    stage: &str,
) {
    let addr = 0x30000;
    let count = (width * height * 4) as usize;
    let mut expected = [0xa5; 112]; // Guard both ends of the actual destination.
    let mut actual = expected;
    mem.write(addr, &expected).unwrap();
    expected[4..4 + count].copy_from_slice(&pixels(labels));
    gl.dispatch_command(
        mem,
        &GlesCommand::ReadPixelsRgba8 {
            dst_addr: addr + 4,
            width,
            height,
        },
    )
    .unwrap_or_else(|e| panic!("{stage}: {e:?}"));
    mem.read(addr, &mut actual).unwrap();
    assert_eq!(actual, expected, "{stage}");
}

#[test]
fn scissored_two_pass_renderbuffer_readback() {
    let mut gl = GuestGlesContext::new();
    assert_eq!(gl.backend_kind(), RenderBackendKind::Software);
    let mut mem = GuestMemory::new();
    let source = pixels(b"ABCDEF");
    mem.map(0x10000, source.len(), Perms::READ, &source)
        .unwrap();
    mem.map(0x30000, 112, Perms::READ_WRITE, &[]).unwrap();

    gl.create_surface(4, 2).unwrap();
    gl.clear_color(0., 1., 1., 1.);
    gl.clear().unwrap();

    let texture = gl.upload_texture_rgba8(&mem, 0x10000, 3, 2).unwrap();
    let src = gl.create_framebuffer().unwrap();
    gl.bind_framebuffer(Some(src)).unwrap();
    gl.framebuffer_texture_2d(Some(texture)).unwrap();

    let mid = gl.create_framebuffer().unwrap();
    gl.bind_framebuffer_target(FramebufferTarget::Draw, Some(mid))
        .unwrap();
    let color = gl.create_renderbuffer().unwrap();
    gl.bind_renderbuffer(Some(color)).unwrap();
    gl.renderbuffer_storage(RenderbufferFormat::Rgba8, 6, 4)
        .unwrap();
    gl.framebuffer_renderbuffer(FramebufferAttachment::Color0, Some(color))
        .unwrap();
    gl.clear_color(0., 0., 0., 1.);
    gl.clear().unwrap();

    gl.scissor(1, 1, 4, 2).unwrap();
    gl.set_scissor_test(true);
    gl.dispatch_command(
        &mut mem,
        &GlesCommand::BlitFramebuffer {
            src_x0: 0,
            src_y0: 0,
            src_x1: 3,
            src_y1: 2,
            dst_x0: 0,
            dst_y0: 0,
            dst_x1: 6,
            dst_y1: 4,
            filter: TextureFilter::Nearest,
        },
    )
    .unwrap();
    read_equals(
        &mut gl,
        &mut mem,
        3,
        2,
        b"ABCDEF",
        "READ still returns source after pass one",
    );

    gl.bind_framebuffer_target(FramebufferTarget::Draw, None)
        .unwrap();
    gl.bind_framebuffer_target(FramebufferTarget::Read, Some(mid))
        .unwrap();
    let intermediate = b".......ABBC..DEEF......."; // ...... / .ABBC. / .DEEF. / ......
    read_equals(
        &mut gl,
        &mut mem,
        6,
        4,
        intermediate,
        "fresh renderbuffer after clipped pass one",
    );

    gl.set_scissor_test(false);
    gl.dispatch_command(
        &mut mem,
        &GlesCommand::BlitFramebuffer {
            src_x0: 1,
            src_y0: 1,
            src_x1: 5,
            src_y1: 3,
            dst_x0: 0,
            dst_y0: 0,
            dst_x1: 4,
            dst_y1: 2,
            filter: TextureFilter::Nearest,
        },
    )
    .unwrap();
    read_equals(
        &mut gl,
        &mut mem,
        6,
        4,
        intermediate,
        "pass two preserved source renderbuffer",
    );

    gl.bind_framebuffer_target(FramebufferTarget::Draw, Some(src))
        .unwrap();
    gl.bind_framebuffer_target(FramebufferTarget::Read, None)
        .unwrap();
    read_equals(
        &mut gl,
        &mut mem,
        4,
        2,
        b"ABBCDEEF",
        "final typed read from default, not current DRAW texture",
    );
}
