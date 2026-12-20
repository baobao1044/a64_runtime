"""Prove EGL/GLES 3 draw + swap on our own hidden Win32 window, without APK input."""

import ctypes as ct
from ctypes import wintypes as wt
import importlib.util
import json
import os
from pathlib import Path
import sys
import time
import uuid


if sys.platform != "win32" or ct.sizeof(ct.c_void_p) != 8:
    raise SystemExit("requires 64-bit Windows Python")

sys.dont_write_bytecode = True
KNOWN_PROBE = Path(__file__).resolve().parent.parent / "gles3" / "probe.py"
SPEC = importlib.util.spec_from_file_location("_fixture_gles_readback", KNOWN_PROBE)
host = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(host)

P, I, U, ints, require, bind = host.P, host.I, host.U, host.ints, host.require, host.bind
SIZE = host.SIZE
EVENT = 0x8001  # WM_APP+1, only our window recognizes this fixture command.
EGL_SUCCESS = 0x3000
WP, LP = ct.c_size_t, ct.c_ssize_t
WNDPROC = ct.WINFUNCTYPE(LP, P, U, WP, LP)


class WNDCLASSW(ct.Structure):
    _fields_ = [
        ("style", U), ("proc", WNDPROC), ("cls_extra", I), ("win_extra", I),
        ("instance", P), ("icon", P), ("cursor", P), ("brush", P),
        ("menu_name", wt.LPCWSTR), ("class_name", wt.LPCWSTR),
    ]


class MSG(ct.Structure):
    _fields_ = [
        ("hwnd", P), ("message", U), ("wparam", WP), ("lparam", LP),
        ("time", U), ("pt", wt.POINT), ("private", U),
    ]


class OwnedWindow:
    def __init__(self, kernel):
        self.kernel = kernel
        self.user = ct.WinDLL("user32.dll", use_last_error=True, winmode=host.SYSTEM32)
        self.state = 0
        self.delivered = 0
        self.hwnd = None
        self.registered = False
        self.name = f"DotGles3Fixture_{os.getpid()}_{uuid.uuid4().hex}"
        self.instance = bind(kernel, "GetModuleHandleW", P, wt.LPCWSTR)(None)
        require(self.instance, "missing current executable module")
        self.thread = bind(kernel, "GetCurrentThreadId", U)()
        forward = bind(self.user, "DefWindowProcW", LP, P, U, WP, LP)

        @WNDPROC
        def proc(hwnd, msg, wparam, lparam):
            if msg == EVENT and hwnd == self.hwnd:
                if self.delivered == 0 and wparam == 1 and lparam == 0:
                    self.state = 1
                    self.delivered = 1
                return 0
            return forward(hwnd, msg, wparam, lparam)

        self.proc = proc  # Must outlive HWND and any native callback.
        self.registration = WNDCLASSW()
        self.registration.proc = proc
        self.registration.instance = self.instance
        self.registration.class_name = self.name

    def __enter__(self):
        register = bind(self.user, "RegisterClassW", ct.c_uint16, ct.POINTER(WNDCLASSW))
        require(register(ct.byref(self.registration)),
                f"RegisterClassW: Win32 error {ct.get_last_error()}")
        self.registered = True
        try:
            create = bind(self.user, "CreateWindowExW", P, U, wt.LPCWSTR, wt.LPCWSTR,
                          U, I, I, I, I, P, P, P, P)
            # A borderless top-level HWND (not a message-only window); no
            # WS_VISIBLE, no activation, and no call to ShowWindow.
            self.hwnd = create(0x08000080, self.name, "Owned hidden GLES fixture",
                               0x80000000, 0, 0, SIZE, SIZE,
                               None, None, self.instance, None)
            require(self.hwnd, f"CreateWindowExW: Win32 error {ct.get_last_error()}")
            self.check_hidden()
            return self
        except BaseException:
            self.__exit__(*sys.exc_info())
            raise

    def check_hidden(self):
        valid = bind(self.user, "IsWindow", wt.BOOL, P)
        visible = bind(self.user, "IsWindowVisible", wt.BOOL, P)
        owner = bind(self.user, "GetWindowThreadProcessId", U, P, ct.POINTER(U))
        client = bind(self.user, "GetClientRect", wt.BOOL, P, ct.POINTER(wt.RECT))
        pid, rect = U(), wt.RECT()
        require(self.hwnd and valid(self.hwnd), "fixture HWND invalid")
        require(owner(self.hwnd, ct.byref(pid)) == self.thread and pid.value == os.getpid(),
                "fixture HWND must belong to this process and thread")
        require(not visible(self.hwnd), "fixture unexpectedly visible")
        require(client(self.hwnd, ct.byref(rect)),
                f"GetClientRect: Win32 error {ct.get_last_error()}")
        extent = (rect.right - rect.left, rect.bottom - rect.top)
        require(extent == (SIZE, SIZE), f"unexpected fixture client size: {extent!r}")
        return extent

    def toggle_palette(self):
        self.check_hidden()
        post = bind(self.user, "PostMessageW", wt.BOOL, P, U, WP, LP)
        peek = bind(self.user, "PeekMessageW", wt.BOOL,
                    ct.POINTER(MSG), P, U, U, U)
        dispatch = bind(self.user, "DispatchMessageW", LP, ct.POINTER(MSG))
        require(self.state == self.delivered == 0, "fixture event requested twice")
        require(post(self.hwnd, EVENT, 1, 0),
                f"PostMessageW own HWND: Win32 error {ct.get_last_error()}")
        deadline = time.monotonic() + 0.5
        message = MSG()
        for _ in range(32):
            if peek(ct.byref(message), self.hwnd, EVENT, EVENT, 1):  # PM_REMOVE
                require(message.hwnd == self.hwnd and message.message == EVENT,
                        "unexpected fixture message target")
                dispatch(ct.byref(message))
                if self.delivered == 1:
                    return
            if time.monotonic() >= deadline:
                break
            time.sleep(0.005)
        raise RuntimeError("timed out waiting for fixture-owned palette event")

    def __exit__(self, *_):
        if self.hwnd:
            destroy = bind(self.user, "DestroyWindow", wt.BOOL, P)
            destroy(self.hwnd)
            self.hwnd = None
        if self.registered:
            unregister = bind(self.user, "UnregisterClassW", wt.BOOL, wt.LPCWSTR, P)
            unregister(self.name, self.instance)
            self.registered = False


def window_probe(egl, gl, window):
    ip = ct.POINTER(I)
    get_proc = bind(egl, "eglGetProcAddress", P, ct.c_char_p)
    display_proc = get_proc(b"eglGetPlatformDisplayEXT")
    require(display_proc, "ANGLE eglGetPlatformDisplayEXT unavailable")
    get_display = ct.WINFUNCTYPE(P, U, P, ip)(display_proc)
    init = bind(egl, "eglInitialize", U, P, ip, ip)
    get_error = bind(egl, "eglGetError", I)
    choose = bind(egl, "eglChooseConfig", U, P, ip, ct.POINTER(P), I, ip)
    bind_api = bind(egl, "eglBindAPI", U, U)
    # The only surface constructor in this path. Never call the pbuffer probe.
    create_surface = bind(egl, "eglCreateWindowSurface", P, P, P, P, ip)
    query_surface = bind(egl, "eglQuerySurface", U, P, P, I, ip)
    create_context = bind(egl, "eglCreateContext", P, P, P, P, ip)
    set_current = bind(egl, "eglMakeCurrent", U, P, P, P, P)
    get_current_surface = bind(egl, "eglGetCurrentSurface", P, I)
    get_current_context = bind(egl, "eglGetCurrentContext", P)
    swap = bind(egl, "eglSwapBuffers", U, P, P)
    destroy_context = bind(egl, "eglDestroyContext", U, P, P)
    destroy_surface = bind(egl, "eglDestroySurface", U, P, P)
    terminate = bind(egl, "eglTerminate", U, P)
    release = bind(egl, "eglReleaseThread", U)
    gl_get = bind(gl, "glGetIntegerv", None, U, ip)
    gl_error = bind(gl, "glGetError", U)

    def check(result, step):
        error = get_error()
        require(result and error == EGL_SUCCESS, f"{step}: EGL error 0x{error:04x}")

    display = get_display(host.EGL_PLATFORM_ANGLE, None, ints(
        host.EGL_PLATFORM_ANGLE_TYPE, host.EGL_PLATFORM_ANGLE_TYPE_D3D11,
        host.EGL_PLATFORM_ANGLE_DEVICE_TYPE, host.EGL_PLATFORM_ANGLE_DEVICE_TYPE_HARDWARE,
        host.NO))
    check(display, "D3D11 hardware display")
    major, minor = I(), I()
    check(init(display, ct.byref(major), ct.byref(minor)), "eglInitialize")
    context = surface = None
    try:
        check(bind_api(host.EGL_OPENGL_ES_API), "eglBindAPI")
        config, count = P(), I()
        attrs = ints(0x3033, 0x0004, 0x3040, 0x0040,  # EGL_WINDOW_BIT, EGL_OPENGL_ES3_BIT
                     0x3024, 8, 0x3023, 8, 0x3022, 8, 0x3021, 8,
                     0x3032, 0, 0x3031, 0, host.NO)
        check(choose(display, attrs, ct.byref(config), 1, ct.byref(count)), "eglChooseConfig")
        require(count.value == 1 and config, "no ES3 EGL_WINDOW_BIT config")
        hwnd_extent = window.check_hidden()
        surface = create_surface(display, config, window.hwnd, ints(host.NO))
        check(surface, "eglCreateWindowSurface (owned hidden HWND)")
        extent = []
        for attr in (host.EGL_WIDTH, host.EGL_HEIGHT):
            size = I()
            check(query_surface(display, surface, attr, ct.byref(size)), "eglQuerySurface")
            extent.append(size.value)
        require(tuple(extent) == hwnd_extent, "EGL extent does not match own HWND client area")
        context = create_context(display, config, None, ints(0x3098, 3, host.NO))
        check(context, "eglCreateContext GLES3")
        check(set_current(display, surface, surface, context), "eglMakeCurrent (window)")

        frames = []
        for expected_word in (0, 1):
            window.check_hidden()
            require(get_current_context() == context
                    and get_current_surface(0x3059) == surface  # EGL_DRAW
                    and get_current_surface(0x305A) == surface,  # EGL_READ
                    "window surface not current for EGL draw/read")
            for token in (0x8CA6, 0x8CAA):  # GL_DRAW/READ_FRAMEBUFFER_BINDING
                fbo = I(-1)
                gl_get(token, ct.byref(fbo))
                require(fbo.value == 0 and gl_error() == 0, "default framebuffer not current")
            require(window.state == expected_word, "wrong fixture event-derived uniform")
            frame = host.gl_capture(gl, window.state)
            require(frame.pop("pbuffer") == extent, "reference readback extent mismatch")
            check(swap(display, surface), "eglSwapBuffers (owned hidden HWND)")
            window.check_hidden()
            frames.append(frame)
            if expected_word == 0:
                window.toggle_palette()
        require(window.delivered == 1, "own event did not run its WndProc exactly once")
        require(frames[0]["rgba_sha256"] != frames[1]["rgba_sha256"],
                "palette event did not change actual readback")
        require(frames[0]["vertical_cut_px"] == frames[1]["vertical_cut_px"],
                "palette event changed geometry")
        return {
            "apk_input": False, "window_surface": True, "window_visible": False,
            "pbuffer_fallback": False, "dwm_presentation_verified": False,
            "egl": [major.value, minor.value], "surface_extent": extent,
            "own_palette_events": window.delivered, "window_swap_successes": len(frames),
            "frames": frames,
        }
    finally:
        set_current(display, None, None, None)
        if context:
            destroy_context(display, context)
        if surface:
            destroy_surface(display, surface)
        terminate(display)
        release()


def main():
    kernel = ct.WinDLL("kernel32.dll", use_last_error=True, winmode=host.SYSTEM32)
    loader = bind(kernel, "SetDefaultDllDirectories", wt.BOOL, U)
    require(loader(host.USER_DIRS | host.SYSTEM32), "could not restrict process DLL lookup")
    paths = [host.trusted_dll(name) for name in host.PINNED]
    with os.add_dll_directory(str(host.ANGLE)):
        egl, gl = [ct.WinDLL(str(path), winmode=host.DLL_LOAD_DIR | host.SYSTEM32)
                   for path in paths]
        for dll, path in zip((egl, gl), paths):
            host.angle_paths(kernel, dll, path)
        with OwnedWindow(kernel) as window:
            result = window_probe(egl, gl, window)
    result["angle_sha256"] = host.PINNED
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
