"""Verify an owned split set with Rust, then compile its exact shader bytes on ANGLE."""

import ctypes as ct
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from contextlib import contextmanager


if sys.platform != "win32" or ct.sizeof(ct.c_void_p) != 8:
    raise SystemExit("requires 64-bit Windows Python")

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("_fixture_angle_loader", ROOT / "fixtures/gles3/probe.py")
host = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(host)
P, I, U, ints, require, bind = host.P, host.I, host.U, host.ints, host.require, host.bind
SIZE = 32
MAX_SOURCE = 4096
RUNTIME = ROOT / "target/release/a64_runtime.exe"
OWNED = ROOT / "fixtures/signed_shader_splits"
BASE = OWNED / "base.apk"
FEATURES = (OWNED / "feature-A.apk", OWNED / "feature-B.apk")
ARCHIVES = {
    BASE: (8279, "c7984100aa63df273fc3752f876f090840c6cc1b5140311f36906691126ce969"),
    FEATURES[0]: (8409, "f6b3df8357dcef7bf7294f78566ad895675d216fe02d6d39f5407e2c80180577"),
    FEATURES[1]: (8409, "e80eefd898d623c3362ab45f58293171b0d0e908484f89e60e4ccfaaa4ca2dff"),
}
SOURCE_LINE = re.compile(rb"source_hex=([0-9a-f]{2,8192})\r?\n")
# Fixed independent pins for exact known source bytes, never read from the CLI
# or from an APK manifest. Expected colors are an independent pixel oracle.
VERTEX = "53f02eb6c4ef5a3485c01a10eaf4fc8861d49add42e98733074ca6a0edd3f495"
ORACLE = {
    "A": ("95a25e39b6ff630dbcfa43cf789bd765ce8d17d17b43e3d11004162914a2664c",
          bytes((255, 0, 0, 255)),
          "4ab589b8423c13f8f33994356d5b696d9b3b56d968e1939f2088c53b5149e6cf"),
    "B": ("e41f2ee4ddd4545d0e35aa0b2b60d48dfaf467e849c44831b8ad47e7223fa3dc",
          bytes((0, 255, 255, 255)),
          "f8189aede8290aa3c48aa45e4b7946b77aec52fe17e53e67a7166894c7ed9fde"),
}


class SourcePinError(RuntimeError):
    pass


def digest(data):
    return hashlib.sha256(data).hexdigest()


def cli(leaf, *archives):
    require(RUNTIME.resolve(strict=True) == RUNTIME and RUNTIME.is_file(),
            "missing or redirected trusted local Rust release executable")
    for path in archives:
        require(path.resolve(strict=True) == path and path.is_file(), "missing or redirected owned fixture")
    # Fixed trusted child, no shell or user-supplied paths. The Rust CLI itself
    # enforces MAX_SOURCE and emits one short line when all validation passes.
    out = subprocess.run(
        [str(RUNTIME), "apk-shader-source-verified", leaf, *(str(p) for p in archives)],
        cwd=ROOT, shell=False, creationflags=subprocess.CREATE_NO_WINDOW,
        stdin=subprocess.DEVNULL, capture_output=True, timeout=10, check=False,
    )
    require(len(out.stdout) <= 2 * MAX_SOURCE + 13 and len(out.stderr) <= 4096,
            "unexpected bounded CLI protocol output size")
    return out


def source_asset(leaf, base, split, expected_sha):
    out = cli(leaf, base, split)
    require(out.returncode == 0 and not out.stderr, f"Rust did not supply verified {leaf}: {out.stderr!r}")
    match = SOURCE_LINE.fullmatch(out.stdout)
    require(match and len(match[1]) % 2 == 0, "unexpected source_hex protocol")
    data = bytes.fromhex(match[1].decode("ascii"))
    require(0 < len(data) <= MAX_SOURCE and data.startswith(b"#version 300 es"),
            "shader source out of strict fixture profile")
    if digest(data) != expected_sha:
        raise SourcePinError("authenticated shader bytes do not match the fixed compile allowlist")
    return data


def preflight():
    for path, (length, sha) in ARCHIVES.items():
        require(path.resolve(strict=True) == path and path.is_file(), "missing or redirected owned shader archive")
        with path.open("rb") as source:
            archive = source.read(length + 1)
        require(len(archive) == length and digest(archive) == sha, "wrong fixed owned shader archive")
    # Fail the entire preflight before loading ANGLE if any negative input emits
    # a source line or otherwise reaches the success path.
    negatives = (
        ("wrong_signer", b"SignerMismatch", "fragment.glsl", BASE, ROOT / "fixtures/signed_splits/split_B.apk"),
        ("unsigned_part", b"NoSigningBlock", "fragment.glsl", BASE, ROOT / "fixtures/split/config.en.apk"),
        ("unknown_leaf", b"unexpected shader fixture leaf", "unknown.glsl", BASE, FEATURES[0]),
        ("missing_shader_asset", b"AssetNotFound", "fragment.glsl", BASE),
    )
    results = {}
    for name, expected, leaf, *files in negatives:
        out = cli(leaf, *files)
        require(out.returncode != 0 and not out.stdout and expected in out.stderr,
                f"negative {name} did not refuse before GPU: {out.stderr!r}")
        results[name] = "Rust refused before source emission"
    try:
        source_asset("fragment.glsl", BASE, FEATURES[1], ORACLE["A"][0])
    except SourcePinError:
        results["wrong_asset_pin"] = "authenticated source rejected by compile allowlist"
    else:
        raise RuntimeError("wrong source pin unexpectedly passed")
    assets = []
    for name, split in zip(("A", "B"), FEATURES):
        vert = source_asset("vertex.glsl", BASE, split, VERTEX)
        frag = source_asset("fragment.glsl", BASE, split, ORACLE[name][0])
        assets.append((name, vert, frag))
    require(assets[0][1] == assets[1][1] and assets[0][2] != assets[1][2],
            "only the authentic feature fragment source should differ")
    return results, assets


@contextmanager
def pbuffer(egl, gl):
    ip = ct.POINTER(I)
    proc = bind(egl, "eglGetProcAddress", P, ct.c_char_p)(b"eglGetPlatformDisplayEXT")
    require(proc, "missing ANGLE platform display entry point")
    display_from_platform = ct.WINFUNCTYPE(P, U, P, ip)(proc)
    init = bind(egl, "eglInitialize", U, P, ip, ip)
    get_error = bind(egl, "eglGetError", I)
    choose = bind(egl, "eglChooseConfig", U, P, ip, ct.POINTER(P), I, ip)
    bind_api = bind(egl, "eglBindAPI", U, U)
    create_surface = bind(egl, "eglCreatePbufferSurface", P, P, P, ip)
    query = bind(egl, "eglQuerySurface", U, P, P, I, ip)
    create_context = bind(egl, "eglCreateContext", P, P, P, P, ip)
    current = bind(egl, "eglMakeCurrent", U, P, P, P, P)
    current_surface = bind(egl, "eglGetCurrentSurface", P, I)
    destroy_context = bind(egl, "eglDestroyContext", U, P, P)
    destroy_surface = bind(egl, "eglDestroySurface", U, P, P)
    terminate = bind(egl, "eglTerminate", U, P)
    release = bind(egl, "eglReleaseThread", U)
    numeric = bind(gl, "glGetIntegerv", None, U, ip)
    string = bind(gl, "glGetString", ct.c_char_p, U)
    gl_error = bind(gl, "glGetError", U)

    def check(ok, step):
        error = get_error()
        require(ok and error == 0x3000, f"{step}: EGL error 0x{error:04x}")

    display = display_from_platform(host.EGL_PLATFORM_ANGLE, None, ints(
        host.EGL_PLATFORM_ANGLE_TYPE, host.EGL_PLATFORM_ANGLE_TYPE_D3D11,
        host.EGL_PLATFORM_ANGLE_DEVICE_TYPE, host.EGL_PLATFORM_ANGLE_DEVICE_TYPE_HARDWARE, host.NO))
    check(display, "select hardware D3D11 EGL display")
    major, minor = I(), I()
    check(init(display, ct.byref(major), ct.byref(minor)), "initialize EGL display")
    surface = context = None
    try:
        check(bind_api(host.EGL_OPENGL_ES_API), "bind OpenGL ES")
        config, count = P(), I()
        attrs = ints(0x3033, 0x0001, 0x3040, 0x0040,
                     0x3024, 8, 0x3023, 8, 0x3022, 8, 0x3021, 8,
                     0x3032, 0, 0x3031, 0, host.NO)
        check(choose(display, attrs, ct.byref(config), 1, ct.byref(count)), "choose EGL config")
        require(count.value == 1 and config, "no RGBA8 GLES3 pbuffer config")
        surface = create_surface(display, config, ints(host.EGL_WIDTH, SIZE, host.EGL_HEIGHT, SIZE, host.NO))
        check(surface, "create pbuffer")
        for key in (host.EGL_WIDTH, host.EGL_HEIGHT):
            size = I()
            check(query(display, surface, key, ct.byref(size)), "query pbuffer size")
            require(size.value == SIZE, "unexpected pbuffer dimensions")
        context = create_context(display, config, None, ints(0x3098, 3, host.NO))
        check(context, "create GLES3 context")
        check(current(display, surface, surface, context), "make pbuffer current")
        require(current_surface(0x3059) == surface and current_surface(0x305A) == surface,
                "wrong draw/read surface")
        gl_major, gl_minor = I(), I()
        numeric(0x821B, ct.byref(gl_major))
        numeric(0x821C, ct.byref(gl_minor))
        require(gl_major.value >= 3 and gl_error() == 0, "GLES 3 context required")
        version, renderer, glsl = (string(t) for t in (0x1F02, 0x1F01, 0x8B8C))
        require(version and renderer and glsl, "missing GLES identification strings")
        yield {"egl": [major.value, minor.value], "gles": [gl_major.value, gl_minor.value],
               "gl_version": version.decode("ascii"), "gl_renderer": renderer.decode("ascii"),
               "glsl": glsl.decode("ascii"), "extent": [SIZE, SIZE]}
    finally:
        current(display, None, None, None)
        if context:
            destroy_context(display, context)
        if surface:
            destroy_surface(display, surface)
        terminate(display)
        release()


def compile_and_capture(gl, variant, vertex, fragment):
    up, ip = ct.POINTER(U), ct.POINTER(I)
    gl_error = bind(gl, "glGetError", U)
    create_shader = bind(gl, "glCreateShader", U, U)
    shader_src = bind(gl, "glShaderSource", None, U, I, ct.POINTER(ct.c_char_p), ip)
    compile_shader = bind(gl, "glCompileShader", None, U)
    shader_iv = bind(gl, "glGetShaderiv", None, U, U, ip)
    shader_log = bind(gl, "glGetShaderInfoLog", None, U, I, ip, P)
    del_shader = bind(gl, "glDeleteShader", None, U)
    create_program = bind(gl, "glCreateProgram", U)
    attach = bind(gl, "glAttachShader", None, U, U)
    link = bind(gl, "glLinkProgram", None, U)
    program_iv = bind(gl, "glGetProgramiv", None, U, U, ip)
    program_log = bind(gl, "glGetProgramInfoLog", None, U, I, ip, P)
    use = bind(gl, "glUseProgram", None, U)
    del_program = bind(gl, "glDeleteProgram", None, U)
    gen_vao = bind(gl, "glGenVertexArrays", None, I, up)
    bind_vao = bind(gl, "glBindVertexArray", None, U)
    del_vao = bind(gl, "glDeleteVertexArrays", None, I, up)
    viewport = bind(gl, "glViewport", None, I, I, I, I)
    disable = bind(gl, "glDisable", None, U)
    pixel_store = bind(gl, "glPixelStorei", None, U, I)
    clear_color = bind(gl, "glClearColor", None, *([ct.c_float] * 4))
    clear = bind(gl, "glClear", None, U)
    draw = bind(gl, "glDrawArrays", None, U, I, I)
    read = bind(gl, "glReadPixels", None, I, I, I, I, U, U, P)

    def status(obj, token, iv, log, label):
        result = I()
        iv(obj, token, ct.byref(result))
        if result.value != 1:
            diagnostic = ct.create_string_buffer(1024)
            log(obj, len(diagnostic), None, diagnostic)
            raise RuntimeError(f"{label}: {diagnostic.value!r}")

    def gl_ok(label):
        err = gl_error()
        require(err == 0, f"{label}: GL error 0x{err:04x}")

    fragment_pin, rgba, expected_pixel_hash = ORACLE[variant]
    stages = ((0x8B31, vertex, VERTEX), (0x8B30, fragment, fragment_pin))
    shader_ids, program, vao = [], 0, U()
    try:
        for kind, source_bytes, pin in stages:
            # The exact immutable bytes decoded from Rust stdout are the only
            # input to glShaderSource, with explicit length and no transcoding.
            require(digest(source_bytes) == pin, "shader bytes changed before GL")
            shader = create_shader(kind)
            require(shader, "glCreateShader returned zero")
            shader_ids.append(shader)
            source, length = ct.c_char_p(source_bytes), I(len(source_bytes))
            shader_src(shader, 1, ct.byref(source), ct.byref(length))
            compile_shader(shader)
            status(shader, 0x8B81, shader_iv, shader_log, f"compile stage {kind:#x}")
        program = create_program()
        require(program, "glCreateProgram returned zero")
        for shader in shader_ids:
            attach(program, shader)
        link(program)
        status(program, 0x8B82, program_iv, program_log, "link")
        use(program)
        gen_vao(1, ct.byref(vao))
        require(vao.value, "glGenVertexArrays returned zero")
        bind_vao(vao.value)
        viewport(0, 0, SIZE, SIZE)
        disable(0x0BD0)  # GL_DITHER
        pixel_store(0x0D05, 1)  # GL_PACK_ALIGNMENT
        clear_color(1.0, 0.0, 1.0, 1.0)
        clear(0x4000)  # GL_COLOR_BUFFER_BIT
        sentinel = (ct.c_ubyte * 4)()
        read(0, 0, 1, 1, 0x1908, 0x1401, sentinel)  # GL_RGBA, GL_UNSIGNED_BYTE
        gl_ok("check magenta pre-render clear")
        require(bytes(sentinel) == bytes((255, 0, 255, 255)), "clear sentinel mismatch")
        draw(0x0004, 0, 3)  # GL_TRIANGLES
        gl_ok("draw")
        pixels = (ct.c_ubyte * (SIZE * SIZE * 4))()
        read(0, 0, SIZE, SIZE, 0x1908, 0x1401, pixels)
        gl_ok("readback")
        raw = bytes(pixels)
        require(raw == rgba * (SIZE * SIZE), "actual pixels differ from independent expected color")
        require(digest(raw) == expected_pixel_hash, "actual pixel digest differs")
        return {
            "split": variant, "vertex_sha256": digest(vertex), "fragment_sha256": digest(fragment),
            "vertex_bytes": len(vertex), "fragment_bytes": len(fragment),
            "verified_pixels": SIZE * SIZE, "rgba": list(rgba), "rgba_sha256": digest(raw),
            "compiled_from_verified_cli_bytes": True,
        }
    finally:
        bind_vao(0)
        if vao.value:
            del_vao(1, ct.byref(vao))
        use(0)
        if program:
            del_program(program)
        for shader in shader_ids:
            del_shader(shader)


def run():
    rejected, assets = preflight()
    kernel = ct.WinDLL("kernel32.dll", winmode=host.SYSTEM32)
    policy = bind(kernel, "SetDefaultDllDirectories", ct.c_int, U)
    require(policy(host.USER_DIRS | host.SYSTEM32), "could not restrict process DLL lookup")
    paths = [host.trusted_dll(name) for name in host.PINNED]
    with os.add_dll_directory(str(host.ANGLE)):
        egl, gl = [ct.WinDLL(str(path), winmode=host.DLL_LOAD_DIR | host.SYSTEM32) for path in paths]
        for dll, path in zip((egl, gl), paths):
            host.angle_paths(kernel, dll, path)
        with pbuffer(egl, gl) as hardware:
            outputs = [compile_and_capture(gl, *item) for item in assets]
    require(outputs[0]["rgba_sha256"] != outputs[1]["rgba_sha256"], "A/B outputs did not change")
    return {"apk_input": True, "dex_drives_gles_api": False, "window_visible": False,
            "surface": "EGL pbuffer", "hardware": hardware, "rejected_before_gpu": rejected,
            "outputs": outputs, "angle_sha256": host.PINNED,
            "apk_sha256": {path.name: sha for path, (_, sha) in ARCHIVES.items()}}


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
