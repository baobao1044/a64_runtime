"""Exercise host GLES 3 on a headless D3D11 ANGLE pbuffer using owned shader data only."""

import argparse
import ctypes as ct
import hashlib
import json
import os
from pathlib import Path
import struct
import sys


ROOT = Path(__file__).resolve().parent
ANGLE = Path(r"C:\Program Files\Krita (x64)\bin")
PINNED = {
    "libEGL.dll": "6f97ae71033b17e8a8c93d5981bb44d69b441250fdf08320516e2197eee3694b",
    "libGLESv2.dll": "4a25ec1cdc5d99965e6db125c5f7d047c1ebc484c754a2d022c5249ea5efb9e9",
}
DLL_LOAD_DIR, USER_DIRS, SYSTEM32 = 0x100, 0x400, 0x800
SIZE = 32
NO = 0x3038                     # EGL_NONE
EGL_OPENGL_ES_API = 0x30A0
EGL_PLATFORM_ANGLE = 0x3202
EGL_PLATFORM_ANGLE_TYPE = 0x3203
EGL_PLATFORM_ANGLE_TYPE_D3D11 = 0x3208
EGL_PLATFORM_ANGLE_DEVICE_TYPE = 0x3209
EGL_PLATFORM_ANGLE_DEVICE_TYPE_HARDWARE = 0x320A
EGL_WIDTH, EGL_HEIGHT = 0x3057, 0x3056
P, I, U = ct.c_void_p, ct.c_int32, ct.c_uint32


def require(condition, why):
    if not condition:
        raise RuntimeError(why)


def bind(dll, name, return_type, *args):
    fn = getattr(dll, name)
    fn.restype, fn.argtypes = return_type, args
    return fn


def ints(*values):
    return (I * len(values))(*values)


def trusted_dll(name):
    path = ANGLE / name
    require(path.resolve(strict=True) == path, f"redirected DLL path: {path}")
    raw = path.read_bytes()
    pe = struct.unpack_from("<I", raw, 0x3C)[0]
    require(raw[:2] == b"MZ" and raw[pe:pe + 6] == b"PE\x00\x00\x64\x86", f"not x64 PE: {name}")
    require(hashlib.sha256(raw).hexdigest() == PINNED[name], f"unexpected DLL hash: {name}")
    return path


def angle_paths(kernel, dll, expected):
    read_path = bind(kernel, "GetModuleFileNameW", U, P, ct.POINTER(ct.c_wchar), U)
    buf = ct.create_unicode_buffer(32768)
    size = read_path(dll._handle, buf, len(buf))
    require(0 < size < len(buf) and Path(buf.value) == expected, "unexpected loaded module path")


def gl_capture(gl, word):
    require(type(word) is int and 0 <= word <= 3, "invalid frame word")
    swap_red_blue = word & 1
    vertical_cut = 8 if word & 2 else SIZE // 2
    gl_uint, gl_int = ct.POINTER(U), ct.POINTER(I)
    get_string = bind(gl, "glGetString", ct.c_char_p, U)
    get_integer = bind(gl, "glGetIntegerv", None, U, gl_int)
    get_error = bind(gl, "glGetError", U)

    def check_gl(stage):
        error = get_error()
        require(error == 0, f"{stage}: GL error 0x{error:04x}")

    def string(token):
        raw = get_string(token)
        require(raw, f"missing GL string 0x{token:04x}")
        return raw.decode("utf-8", errors="replace")

    major, minor = I(), I()
    get_integer(0x821B, ct.byref(major))  # GL_MAJOR_VERSION
    get_integer(0x821C, ct.byref(minor))
    check_gl("version")
    require(major.value >= 3, "host ANGLE context is not GLES 3")
    report = {"guest": False, "gl_version": string(0x1F02), "gl_vendor": string(0x1F00),
              "gl_renderer": string(0x1F01), "glsl": string(0x8B8C),
              "gl_numeric_version": [major.value, minor.value]}

    create_shader = bind(gl, "glCreateShader", U, U)
    shader_src = bind(gl, "glShaderSource", None, U, I, ct.POINTER(ct.c_char_p), gl_int)
    compile_shader = bind(gl, "glCompileShader", None, U)
    shader_status = bind(gl, "glGetShaderiv", None, U, U, gl_int)
    shader_log = bind(gl, "glGetShaderInfoLog", None, U, I, gl_int, P)
    del_shader = bind(gl, "glDeleteShader", None, U)
    create_program = bind(gl, "glCreateProgram", U)
    attach_shader = bind(gl, "glAttachShader", None, U, U)
    link_program = bind(gl, "glLinkProgram", None, U)
    program_status = bind(gl, "glGetProgramiv", None, U, U, gl_int)
    program_log = bind(gl, "glGetProgramInfoLog", None, U, I, gl_int, P)
    use_program = bind(gl, "glUseProgram", None, U)
    get_uniform = bind(gl, "glGetUniformLocation", I, U, ct.c_char_p)
    uniform_1i = bind(gl, "glUniform1i", None, I, I)
    del_program = bind(gl, "glDeleteProgram", None, U)
    gen_vao = bind(gl, "glGenVertexArrays", None, I, gl_uint)
    bind_vao = bind(gl, "glBindVertexArray", None, U)
    del_vao = bind(gl, "glDeleteVertexArrays", None, I, gl_uint)
    viewport = bind(gl, "glViewport", None, I, I, I, I)
    disable = bind(gl, "glDisable", None, U)
    clear_color = bind(gl, "glClearColor", None, *([ct.c_float] * 4))
    clear = bind(gl, "glClear", None, U)
    draw = bind(gl, "glDrawArrays", None, U, I, I)
    pixel_store = bind(gl, "glPixelStorei", None, U, I)
    read = bind(gl, "glReadPixels", None, I, I, I, I, U, U, P)

    def verify_status(obj, flag, query, diag, label):
        status = I()
        query(obj, flag, ct.byref(status))
        if status.value != 1:
            log = ct.create_string_buffer(4096)
            diag(obj, len(log), None, log)
            raise RuntimeError(f"{label}: {log.value.decode('utf-8', errors='replace')}")

    shaders, program, vao = [], 0, U()
    try:
        for name, kind in [("pattern.vert", 0x8B31), ("pattern.frag", 0x8B30)]:
            data = (ROOT / name).read_bytes()
            require(0 < len(data) <= 16 * 1024 and b"\0" not in data, "invalid fixture shader data")
            shader = create_shader(kind)
            require(shader, "glCreateShader returned zero")
            shaders.append(shader)
            source, length = ct.c_char_p(data), I(len(data))
            shader_src(shader, 1, ct.byref(source), ct.byref(length))
            compile_shader(shader)
            verify_status(shader, 0x8B81, shader_status, shader_log, name)
        program = create_program()
        require(program, "glCreateProgram returned zero")
        for shader in shaders:
            attach_shader(program, shader)
        link_program(program)
        verify_status(program, 0x8B82, program_status, program_log, "program link")
        use_program(program)
        for name, value in [(b"swap_red_blue", swap_red_blue), (b"vertical_cut", vertical_cut)]:
            location = get_uniform(program, name)
            require(location >= 0, f"required uniform not active: {name!r}")
            uniform_1i(location, value)
        check_gl("set frame uniforms")
        gen_vao(1, ct.byref(vao))
        require(vao.value, "glGenVertexArrays returned zero")
        bind_vao(vao.value)
        viewport(0, 0, SIZE, SIZE)
        disable(0x0BD0)             # GL_DITHER
        pixel_store(0x0D05, 1)     # GL_PACK_ALIGNMENT: tightly packed bottom-to-top RGBA8 rows
        clear_color(1.0, 0.0, 1.0, 1.0)
        clear(0x4000)              # GL_COLOR_BUFFER_BIT
        sample = (ct.c_ubyte * 4)()
        read(0, 0, 1, 1, 0x1908, 0x1401, sample)  # GL_RGBA and GL_UNSIGNED_BYTE
        check_gl("clear readback")
        require(tuple(sample) == (255, 0, 255, 255), "sentinel clear pixel failed")

        draw(0x0004, 0, 3)         # GL_TRIANGLES
        check_gl("draw")
        pixels = (ct.c_ubyte * (SIZE * SIZE * 4))()
        read(0, 0, SIZE, SIZE, 0x1908, 0x1401, pixels)
        check_gl("pattern readback")
        colors = [(255, 0, 0, 255), (0, 255, 0, 255), (0, 0, 255, 255), (255, 255, 0, 255)]
        if swap_red_blue:
            colors = [(blue, green, red, alpha) for red, green, blue, alpha in colors]
        for y in range(SIZE):
            for x in range(SIZE):
                offset = 4 * (y * SIZE + x)
                want = colors[(y >= SIZE // 2) * 2 + (x >= vertical_cut)]
                got = tuple(pixels[offset:offset + 4])
                require(got == want, f"pixel {x},{y}: expected {want}; got {got}")
        report.update({"frame_word": word, "vertical_cut_px": vertical_cut,
                       "pbuffer": [SIZE, SIZE], "clear_rgba": list(sample),
                       "verified_pixels": SIZE * SIZE, "rgba_sha256": hashlib.sha256(bytes(pixels)).hexdigest(),
                       "quadrants_bottom_left_then_row_major": colors})
        return report
    finally:
        bind_vao(0)
        if vao.value:
            del_vao(1, ct.byref(vao))
        use_program(0)
        if program:
            del_program(program)
        for shader in shaders:
            del_shader(shader)


def probe(egl, gl, word=0):
    ptr_int = ct.POINTER(I)
    get_proc = bind(egl, "eglGetProcAddress", P, ct.c_char_p)
    display_proc = get_proc(b"eglGetPlatformDisplayEXT")
    require(display_proc, "ANGLE eglGetPlatformDisplayEXT unavailable")
    get_display = ct.WINFUNCTYPE(P, U, P, ptr_int)(display_proc)
    init = bind(egl, "eglInitialize", U, P, ptr_int, ptr_int)
    get_error = bind(egl, "eglGetError", I)
    choose = bind(egl, "eglChooseConfig", U, P, ptr_int, ct.POINTER(P), I, ptr_int)
    bind_api = bind(egl, "eglBindAPI", U, U)
    surface_create = bind(egl, "eglCreatePbufferSurface", P, P, P, ptr_int)
    surface_query = bind(egl, "eglQuerySurface", U, P, P, I, ptr_int)
    context_create = bind(egl, "eglCreateContext", P, P, P, P, ptr_int)
    current = bind(egl, "eglMakeCurrent", U, P, P, P, P)
    destroy_context = bind(egl, "eglDestroyContext", U, P, P)
    destroy_surface = bind(egl, "eglDestroySurface", U, P, P)
    terminate = bind(egl, "eglTerminate", U, P)
    release = bind(egl, "eglReleaseThread", U)

    def ck(result, stage):
        if not result:
            raise RuntimeError(f"{stage}: EGL error 0x{get_error():04x}")

    display = get_display(EGL_PLATFORM_ANGLE, None, ints(
        EGL_PLATFORM_ANGLE_TYPE, EGL_PLATFORM_ANGLE_TYPE_D3D11,
        EGL_PLATFORM_ANGLE_DEVICE_TYPE, EGL_PLATFORM_ANGLE_DEVICE_TYPE_HARDWARE, NO))
    ck(display, "D3D11 hardware display")
    major, minor = I(), I()
    ck(init(display, ct.byref(major), ct.byref(minor)), "eglInitialize")
    surface = context = None
    try:
        ck(bind_api(EGL_OPENGL_ES_API), "eglBindAPI")
        config, count = P(), I()
        attrs = ints(0x3033, 0x0001, 0x3040, 0x0040,    # PBUFFER_BIT, OPENGL_ES3_BIT
                     0x3024, 8, 0x3023, 8, 0x3022, 8, 0x3021, 8,
                     0x3032, 0, 0x3031, 0, NO)          # no multisampling
        ck(choose(display, attrs, ct.byref(config), 1, ct.byref(count)), "eglChooseConfig")
        require(count.value == 1 and config, "no RGBA8 GLES 3 pbuffer config")
        surface = surface_create(display, config, ints(EGL_WIDTH, SIZE, EGL_HEIGHT, SIZE, NO))
        ck(surface, "eglCreatePbufferSurface")
        for name in [EGL_WIDTH, EGL_HEIGHT]:
            extent = I()
            ck(surface_query(display, surface, name, ct.byref(extent)), "eglQuerySurface")
            require(extent.value == SIZE, "unexpected pbuffer dimensions")
        context = context_create(display, config, None, ints(0x3098, 3, NO))
        ck(context, "eglCreateContext GLES 3")
        ck(current(display, surface, surface, context), "eglMakeCurrent")
        report = gl_capture(gl, word)
        report["egl"] = [major.value, minor.value]
        report["requested_backend"] = "ANGLE D3D11 hardware"
        return report
    finally:
        current(display, None, None, None)
        if context:
            destroy_context(display, context)
        if surface:
            destroy_surface(display, surface)
        terminate(display)
        release()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--word", type=int, choices=range(4), default=0,
                        help="bit 0 swaps red/blue; bit 1 moves the vertical cut from x=16 to x=8")
    word = parser.parse_args().word
    require(sys.platform == "win32" and ct.sizeof(P) == 8, "requires 64-bit Windows Python")
    kernel = ct.WinDLL("kernel32.dll", winmode=SYSTEM32)
    loader = bind(kernel, "SetDefaultDllDirectories", ct.c_int, U)
    require(loader(USER_DIRS | SYSTEM32), "could not restrict DLL lookup to approved directories")
    paths = [trusted_dll(name) for name in PINNED]
    with os.add_dll_directory(str(ANGLE)):
        dlls = [ct.WinDLL(str(path), winmode=DLL_LOAD_DIR | SYSTEM32) for path in paths]
        for dll, path in zip(dlls, paths):
            angle_paths(kernel, dll, path)
        result = probe(*dlls, word)
    result["angle_sha256"] = PINNED
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
