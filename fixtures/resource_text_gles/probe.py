"""Verified, fixed two-APK proof: runtime-selected Unicode text to hardware pbuffer."""

import ctypes as ct
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

from PIL import Image, ImageDraw, ImageFont, __version__ as pil_version, features

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
OWNED = ROOT / "fixtures/resource_ui"
RUNTIME = ROOT / "target/release/a64_runtime.exe"
FONT = Path(r"C:\Windows\Fonts\seguisym.ttf")
FONT_PIN = "a4a35dcc62cd30e1a6c97b695ecef83e59d2b149e3af834f6a49f11851d56b37"
SIZE = 128
N = SIZE * SIZE
NS = "{http://www.w3.org/2000/svg}"
UNSIGNED_PIN = "5b85b848d41be053026b5411ce39631c5e356c31df8f9ba6e60f1ee973153fb8"
# Literal text and top-down L8 mask hashes computed independently of Rust,
# from the fixture specification, pinned font, size, and layout below.
ORACLE = {
    "A": ("Caf\u00e9 42 \u2600",
          "368422654007726ba5e0e1c5308ae4ab73f4e4f54e291bb104f81ba3f1bcab12",
          "58b1a00544959b44a6626787a87123136dded836242a5439ca45057f6fefbba7"),
    "B": ("Ch\u00e0o 99 \u2602",
          "521832307ed03106508e3da5467a1812bdf3fdb6572fbc0bd2090faf76a92946",
          "a4ddbd0d84cd1c2a2cbaf5e6675250d42607798ae181e3eec95b0b2ba6935156"),
}


def sha(b):
    return hashlib.sha256(b).hexdigest()


def need(ok, message):
    if not ok:
        raise ValueError(message)


def checked_file(path, limit):
    need(path.resolve(strict=True) == path and path.is_file(), f"missing or redirected: {path}")
    with path.open("rb") as f:
        raw = f.read(limit + 1)
    need(0 < len(raw) <= limit, f"file size outside fixture profile: {path}")
    return raw


def run_preview(path, pin, svg, *, unsigned=False):
    need(sha(checked_file(path, 64 * 1024)) == pin, f"APK pin differs for {path.name}")
    need(not svg.exists(), "fresh output required")
    p = subprocess.run([str(RUNTIME), "apk-preview-verified", str(path), str(svg)],
                       cwd=ROOT, shell=False, timeout=8, stdin=subprocess.DEVNULL,
                       capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW)
    if unsigned:
        need(p.returncode != 0 and b"NoSigningBlock" in p.stderr and not svg.exists(),
             "unsigned control did not fail at signature verification without output")
        return
    need(p.returncode == 0 and not p.stderr, f"Rust preview failed: {p.stderr[:800]!r}")
    return checked_file(svg, 4096)


def guest_text(svg):
    need(b"<!" not in svg, "unexpected declaration")
    root = ET.fromstring(svg)
    need(root.tag == NS + "svg", "not a fixture SVG")
    nodes = root.findall("./" + NS + "g/" + NS + "text")
    need(len(nodes) == 2 and len(root.findall(".//" + NS + "text")) == 2,
         "expected separate package title and single guest row")
    title, row = nodes
    need(title.text == "com.example.resourceui" and title.get("y") == "66",
         "wrong package title")
    need(row.attrib == {"x": "26", "y": "104", "font-size": "14"} and not list(row),
         "unexpected guest text element")
    need(row.text is not None and 0 < len(row.text) <= 24, "missing or oversized guest row")
    return row.text


def layout(text, font):
    image = Image.new("L", (SIZE, SIZE), 0)
    ImageDraw.Draw(image).text((6, 12), text, font=font, fill=255)
    return image


def check_mask(mask, variant):
    need(len(mask) == N and sha(mask) == ORACLE[variant][2], f"{variant}: wrong glyph mask")


def test_reject(fn, label):
    try:
        fn()
    except ValueError:
        return label
    raise AssertionError(f"control unexpectedly passed: {label}")


def rgba(image):
    return Image.merge("RGBA", (image, image, image, Image.new("L", image.size, 255))).tobytes()


# One fresh, private module instance per worker. Only reuse the checked EGL
# loader/context, not the old split shader or its inputs. Its pbuffer is square.
def egl_helpers():
    spec = importlib.util.spec_from_file_location("_owned_context", ROOT / "fixtures/gles3_signed_shader/probe.py")
    ctx = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ctx)
    ctx.SIZE = SIZE
    return ctx


VERT = b"""#version 300 es
const vec2 c[3] = vec2[3](vec2(-1,-1), vec2(3,-1), vec2(-1,3));
void main() { gl_Position = vec4(c[gl_VertexID],0,1); }"""
FRAG = b"""#version 300 es
precision highp float;
uniform highp sampler2D glyph;
out vec4 output_color;
void main() {
  float coverage = texelFetch(glyph, ivec2(gl_FragCoord.xy), 0).r;
  output_color = vec4(vec3(coverage), 1.0);
}"""


def capture(ctx, gl, actual):
    P, I, U, bind = ctx.P, ctx.I, ctx.U, ctx.bind
    up, ip = ct.POINTER(U), ct.POINTER(I)

    def call(name, restype, argtypes, *args):
        return bind(gl, name, restype, *argtypes)(*args)

    def check():
        error = call("glGetError", U, [])
        need(error == 0, f"GL error 0x{error:04x}")

    tex, vao, program, shaders = U(), U(), 0, []
    try:
        program = call("glCreateProgram", U, [])
        need(program, "glCreateProgram failed")
        for kind, source in ((0x8B31, VERT), (0x8B30, FRAG)):
            shader = call("glCreateShader", U, [U], kind)
            need(shader, "glCreateShader failed")
            shaders.append(shader)
            text = ct.c_char_p(source)
            call("glShaderSource", None, [U, I, ct.POINTER(ct.c_char_p), ip], shader, 1, ct.byref(text), None)
            call("glCompileShader", None, [U], shader)
            status = I()
            call("glGetShaderiv", None, [U, U, ip], shader, 0x8B81, ct.byref(status))
            need(status.value == 1, "fixed host shader compile failed")
            call("glAttachShader", None, [U, U], program, shader)
        call("glLinkProgram", None, [U], program)
        status = I()
        call("glGetProgramiv", None, [U, U, ip], program, 0x8B82, ct.byref(status))
        need(status.value == 1, "fixed host program link failed")
        call("glUseProgram", None, [U], program)
        unit = call("glGetUniformLocation", I, [U, ct.c_char_p], program, b"glyph")
        need(unit >= 0, "glyph uniform not found")
        call("glUniform1i", None, [I, I], unit, 0)
        call("glGenVertexArrays", None, [I, up], 1, ct.byref(vao))
        call("glBindVertexArray", None, [U], vao.value)
        call("glGenTextures", None, [I, up], 1, ct.byref(tex))
        need(vao.value and tex.value, "missing GL object")
        call("glActiveTexture", None, [U], 0x84C0)
        call("glBindTexture", None, [U, U], 0x0DE1, tex.value)
        for pname in [0x2801, 0x2800]:
            call("glTexParameteri", None, [U, U, I], 0x0DE1, pname, 0x2600)  # nearest
        for alignment in [0x0D05, 0x0CF5]:
            call("glPixelStorei", None, [U, I], alignment, 1)
        bottom_up = actual.transpose(Image.Transpose.FLIP_TOP_BOTTOM).tobytes()
        need(len(bottom_up) == N, "invalid mask dimensions")
        buf = (ct.c_ubyte * N).from_buffer_copy(bottom_up)
        call("glTexImage2D", None, [U, I, I, I, I, I, U, U, P],
             0x0DE1, 0, 0x8229, SIZE, SIZE, 0, 0x1903, 0x1401, buf)  # GL_R8, GL_RED
        call("glViewport", None, [I] * 4, 0, 0, SIZE, SIZE)
        call("glDisable", None, [U], 0x0BD0)  # no dithering
        call("glClearColor", None, [ct.c_float] * 4, 1, 0, 1, 1)
        call("glClear", None, [U], 0x4000)
        read = bind(gl, "glReadPixels", None, I, I, I, I, U, U, P)
        sentinel = (ct.c_ubyte * 4)()
        read(0, 0, 1, 1, 0x1908, 0x1401, sentinel)
        check()
        need(bytes(sentinel) == b"\xff\0\xff\xff", "sentinel clear did not reach pbuffer")
        call("glDrawArrays", None, [U, I, I], 0x0004, 0, 3)
        raw = (ct.c_ubyte * (4 * N))()
        read(0, 0, SIZE, SIZE, 0x1908, 0x1401, raw)
        check()
        return Image.frombytes("RGBA", (SIZE, SIZE), bytes(raw)).transpose(Image.Transpose.FLIP_TOP_BOTTOM)
    finally:
        if tex.value:
            call("glDeleteTextures", None, [I, up], 1, ct.byref(tex))
        if vao.value:
            call("glDeleteVertexArrays", None, [I, up], 1, ct.byref(vao))
        call("glUseProgram", None, [U], 0)
        if program:
            call("glDeleteProgram", None, [U], program)
        for shader in shaders:
            call("glDeleteShader", None, [U], shader)


def worker(save=False):
    need(sys.platform == "win32" and ct.sizeof(ct.c_void_p) == 8, "requires 64-bit Windows")
    need(RUNTIME.resolve(strict=True) == RUNTIME and RUNTIME.is_file(), "trusted local release executable required")
    need(sha(checked_file(FONT, 4 * 1024 * 1024)) == FONT_PIN, "installed Segoe UI Symbol differs")
    font = ImageFont.truetype(str(FONT), 22, layout_engine=ImageFont.Layout.BASIC)
    prepared, rejected, outputs, frames = {}, [], {}, {}
    with tempfile.TemporaryDirectory(prefix="resource-glyphs-") as d:
        d = Path(d)
        run_preview(OWNED / "resource-ui-A.apk", UNSIGNED_PIN, d / "unsigned.svg", unsigned=True)
        rejected.append("unsigned APK: Rust rejected before creating SVG")
        for key, (literal, pin, _) in ORACLE.items():
            svg = run_preview(OWNED / f"resource-ui-{key}-v2.apk", pin, d / f"{key}.svg")
            observed = guest_text(svg)
            need(observed == literal, f"wrong Unicode text in verified {key} SVG")
            mask, oracle = layout(observed, font), layout(literal, font)
            check_mask(oracle.tobytes(), key)
            check_mask(mask.tobytes(), key)
            for label, negative in (("blank", bytes(N)), ("swap A/B", layout(ORACLE["B" if key == "A" else "A"][0], font).tobytes()),
                                    ("remove accent", layout(literal.replace("\xe9", "e").replace("\xe0", "a"), font).tobytes()),
                                    ("remove symbol", layout(literal[:-1], font).tobytes())):
                rejected.append(test_reject(lambda: check_mask(negative, key), f"{key}: {label}"))
            prepared[key] = (mask, oracle)
            outputs[key] = {"apk_sha256": pin, "svg_sha256": sha(svg), "guest_text": observed,
                            "guest_utf8_hex": observed.encode().hex(), "mask_sha256": sha(mask.tobytes()),
                            "nonzero_coverage_pixels": N - mask.histogram()[0], "glyph_bounds": mask.getbbox()}

    ctx = egl_helpers()
    host = ctx.host
    kernel = ct.WinDLL("kernel32.dll", winmode=host.SYSTEM32)
    need(host.bind(kernel, "SetDefaultDllDirectories", ct.c_int, host.U)(host.USER_DIRS | host.SYSTEM32),
         "could not restrict loader search")
    paths = [host.trusted_dll(name) for name in host.PINNED]
    with os.add_dll_directory(str(host.ANGLE)):
        egl, gl = [ct.WinDLL(str(path), winmode=host.DLL_LOAD_DIR | host.SYSTEM32) for path in paths]
        for dll, path in zip((egl, gl), paths):
            host.angle_paths(kernel, dll, path)
        with ctx.pbuffer(egl, gl) as hardware:
            for key, (actual, oracle) in prepared.items():
                frame = capture(ctx, gl, actual)
                raw = frame.tobytes()
                need(raw == rgba(oracle), f"{key}: GLES readback != expected full RGBA8 frame")
                check_mask(frame.getchannel("R").tobytes(), key)
                outputs[key].update(verified_pixels=N, top_down_rgba_sha256=sha(raw))
                frames[key] = frame
    need(frames["A"].tobytes() != frames["B"].tobytes(), "both guest inputs yielded the same pixels")
    result = {"scope": "Verified owned guest resource selection; Windows font rasterization / host GLES, no Android UI",
              "visible_window": False, "surface": "offscreen EGL pbuffer", "hardware": hardware,
              "angle_sha256": host.PINNED, "font": FONT.name, "font_sha256": FONT_PIN,
              "pillow": pil_version, "freetype": features.version_module("freetype2"),
              "shader_sha256": {"vertex": sha(VERT), "fragment": sha(FRAG)}, "outputs": outputs,
              "rejected_controls": rejected}
    if save:
        for key, frame in frames.items():
            frame.save(HERE / f"readback-{key}.png")
        (HERE / "windows-proof.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    return result


if __name__ == "__main__":
    if sys.argv[1:] in (["--worker"], ["--worker", "--save"]):
        print(json.dumps(worker("--save" in sys.argv), indent=2))
    elif sys.argv[1:] in ([], ["--save"]):
        subprocess.run([sys.executable, "-B", str(Path(__file__).resolve()), "--worker", *sys.argv[1:]],
                       timeout=45, check=True)
    else:
        raise SystemExit("usage: python probe.py [--save]")
