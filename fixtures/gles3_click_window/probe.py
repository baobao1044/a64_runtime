"""Connect a fixed signed D8 click APK in one Rust child to our hidden Win32 EGL surface."""

import ctypes as ct
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import queue
import re
import subprocess
import sys
import threading
import time
from contextlib import contextmanager


if sys.platform != "win32" or ct.sizeof(ct.c_void_p) != 8:
    raise SystemExit("requires 64-bit Windows Python")
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
SIBLING = ROOT / "fixtures/gles3_window/probe.py"
SPEC = importlib.util.spec_from_file_location("_fixture_native_window", SIBLING)
native = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(native)
host = native.host
P, I, U, ints, require, bind = host.P, host.I, host.U, host.ints, host.require, host.bind
RUNTIME = ROOT / "target/release/a64_runtime.exe"
APK = ROOT / "fixtures/signed_click/signed-click.apk"
APK_SHA256 = "8e9c96470a905499553e3f3604d29a57cda50b85a01f2df52d438862c766acd8"
OWN_EVENT = 0x8003
EVENT_IDS = {"click": 1, "other": 2, "pause": 3, "resume": 4}
LINE_LIMIT = 112
MAX_REPLIES = 7  # initial, 6 actual fixture events; quit has no reply
RESPONSE = re.compile(rb"label=([0-2]) outcome=([A-Za-z0-9_-]{1,64})\r?\n")
EOF = object()
ORACLE = (
    "f244dc2a7a61960cbad1f603961e4f324ec4f444367ca589744b3e60531f22e9",
    "8d51ceabf2cf428cd958f414ef3235a2b05dddf6d550c2c2013b022592f6c977",
    "bb4aae182294aefdad7380228da2ce1b2a408a00890f2b57e10b9a0e61c6dd3f",
)


class ClickWindow(native.OwnedWindow):
    def __init__(self, kernel):
        super().__init__(kernel)
        self.armed = self.accepted = None
        self.sequence = 0
        forward = bind(self.user, "DefWindowProcW", native.LP, P, U, native.WP, native.LP)

        @native.WNDPROC
        def proc(hwnd, msg, wparam, lparam):
            if msg == OWN_EVENT and hwnd == self.hwnd:
                if (wparam, lparam) == self.armed:
                    self.accepted = wparam
                    self.armed = None
                    self.delivered += 1
                return 0
            return forward(hwnd, msg, wparam, lparam)

        self.proc = proc
        self.registration.proc = proc

    def deliver(self, command):
        self.check_hidden()
        require(command in EVENT_IDS and self.armed is None and self.accepted is None,
                "invalid or overlapping synthetic Win32 event")
        self.sequence += 1
        require(self.sequence <= 6, "too many fixture events")
        self.armed = (EVENT_IDS[command], self.sequence)
        post = bind(self.user, "PostMessageW", native.wt.BOOL, P, U, native.WP, native.LP)
        peek = bind(self.user, "PeekMessageW", native.wt.BOOL,
                    ct.POINTER(native.MSG), P, U, U, U)
        dispatch = bind(self.user, "DispatchMessageW", native.LP, ct.POINTER(native.MSG))
        require(post(self.hwnd, OWN_EVENT, *self.armed),
                f"PostMessageW to own hidden HWND failed: {ct.get_last_error()}")
        msg = native.MSG()
        deadline = time.monotonic() + 0.5
        for _ in range(32):
            if peek(ct.byref(msg), self.hwnd, OWN_EVENT, OWN_EVENT, 1):
                require(msg.hwnd == self.hwnd and msg.message == OWN_EVENT,
                        "unexpected fixture native message target")
                dispatch(ct.byref(msg))
                if self.accepted is not None:
                    code, self.accepted = self.accepted, None
                    return next(word for word, known in EVENT_IDS.items() if known == code)
            if time.monotonic() >= deadline:
                break
            time.sleep(0.005)
        raise RuntimeError("own fixture event not delivered")


class Session:
    def __init__(self):
        for path in (RUNTIME, APK):
            require(path.resolve(strict=True) == path and path.is_file(),
                    f"redirected or missing local fixture path: {path}")
        with APK.open("rb") as source:
            raw = source.read(8337)
        require(len(raw) == 8336 and hashlib.sha256(raw).hexdigest() == APK_SHA256,
                "owned signed click APK hash or size mismatch")
        self.replies = queue.Queue(maxsize=MAX_REPLIES + 2)
        self.stderr = b""
        self.remaining = MAX_REPLIES
        self.process = subprocess.Popen(
            [str(RUNTIME), "apk-click-session-verified", str(APK)],
            cwd=ROOT, shell=False, creationflags=subprocess.CREATE_NO_WINDOW,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            bufsize=0,
        )
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.errors = threading.Thread(target=self._read_stderr, daemon=True)
        self.reader.start()
        self.errors.start()

    def _read(self):
        try:
            for _ in range(MAX_REPLIES + 1):
                line = self.process.stdout.readline(LINE_LIMIT + 1)
                if not line:
                    self.replies.put_nowait(EOF)
                    return
                if len(line) > LINE_LIMIT or not line.endswith(b"\n"):
                    self.replies.put_nowait(RuntimeError("unbounded or unterminated child response"))
                    return
                self.replies.put_nowait(line)
        except OSError as e:
            self.replies.put_nowait(e)

    def _read_stderr(self):
        # Keep a bounded diagnostic; no child-supplied text becomes a command.
        try:
            chunks = bytearray()
            while len(chunks) < 4096:
                part = self.process.stderr.read(4096 - len(chunks))
                if not part:
                    break
                chunks.extend(part)
                self.stderr = bytes(chunks)
        except OSError:
            pass

    def __enter__(self):
        return self

    def receive(self):
        require(self.remaining > 0, "too many child replies")
        self.remaining -= 1
        try:
            line = self.replies.get(timeout=5)
        except queue.Empty:
            raise RuntimeError("timed out waiting for Rust click session line") from None
        if line is EOF:
            self.errors.join(0.3)
            detail = self.stderr.decode("ascii", errors="backslashreplace")
            raise RuntimeError(f"Rust click session exited before responding: {detail!r}")
        if isinstance(line, BaseException):
            raise line
        match = RESPONSE.fullmatch(line)
        require(match, f"unexpected click response {line!r}")
        return {"label": int(match[1]), "outcome": match[2].decode("ascii")}

    def _send(self, word):
        require(word in EVENT_IDS or word == "quit", "unsupported child command")
        require(self.process.poll() is None, "Rust fixture already exited")
        wire = word.encode("ascii") + b"\n"
        require(self.process.stdin.write(wire) == len(wire), "short Rust fixture pipe write")

    def command(self, word):
        require(word in EVENT_IDS, "quit is a closing command, not an event")
        self._send(word)
        return self.receive()

    def finish(self):
        require(self.remaining == 0, "child did not complete the fixture protocol")
        self._send("quit")
        self.process.stdin.close()
        require(self.process.wait(timeout=5) == 0, "Rust fixture exit status not successful")
        self.reader.join(1)
        self.errors.join(1)
        require(not self.reader.is_alive() and not self.errors.is_alive(), "child I/O did not stop")
        require(self.replies.get_nowait() is EOF and self.replies.empty(),
                "unexpected output after child quit")

    def __exit__(self, *_):
        if self.process.poll() is None:
            self.process.kill()  # Only the bounded child created by this helper.
            self.process.wait(timeout=5)
        self.reader.join(1)
        self.errors.join(1)
        for file in (self.process.stdin, self.process.stdout, self.process.stderr):
            file.close()


@contextmanager
def native_frames(egl, gl, window):
    """Own one EGL window context and one HWND; no pbuffer entry point in this path."""
    ip = ct.POINTER(I)
    proc = bind(egl, "eglGetProcAddress", P, ct.c_char_p)(b"eglGetPlatformDisplayEXT")
    require(proc, "no EGL ANGLE platform display entry point")
    get_display = ct.WINFUNCTYPE(P, U, P, ip)(proc)
    init = bind(egl, "eglInitialize", U, P, ip, ip)
    get_error = bind(egl, "eglGetError", I)
    choose = bind(egl, "eglChooseConfig", U, P, ip, ct.POINTER(P), I, ip)
    bind_api = bind(egl, "eglBindAPI", U, U)
    surface_for_hwnd = bind(egl, "eglCreateWindowSurface", P, P, P, P, ip)
    query = bind(egl, "eglQuerySurface", U, P, P, I, ip)
    context_for_display = bind(egl, "eglCreateContext", P, P, P, P, ip)
    current = bind(egl, "eglMakeCurrent", U, P, P, P, P)
    current_surface = bind(egl, "eglGetCurrentSurface", P, I)
    current_context = bind(egl, "eglGetCurrentContext", P)
    swap = bind(egl, "eglSwapBuffers", U, P, P)
    destroy_context = bind(egl, "eglDestroyContext", U, P, P)
    destroy_surface = bind(egl, "eglDestroySurface", U, P, P)
    terminate = bind(egl, "eglTerminate", U, P)
    release = bind(egl, "eglReleaseThread", U)
    gl_get = bind(gl, "glGetIntegerv", None, U, ip)
    gl_error = bind(gl, "glGetError", U)

    def check(ok, operation):
        error = get_error()
        require(ok and error == native.EGL_SUCCESS, f"{operation}: EGL error 0x{error:04x}")

    display = get_display(host.EGL_PLATFORM_ANGLE, None, ints(
        host.EGL_PLATFORM_ANGLE_TYPE, host.EGL_PLATFORM_ANGLE_TYPE_D3D11,
        host.EGL_PLATFORM_ANGLE_DEVICE_TYPE, host.EGL_PLATFORM_ANGLE_DEVICE_TYPE_HARDWARE, host.NO,
    ))
    check(display, "create expected hardware D3D11 EGL display")
    major, minor = I(), I()
    check(init(display, ct.byref(major), ct.byref(minor)), "initialize display")
    surface = context = None
    try:
        check(bind_api(host.EGL_OPENGL_ES_API), "bind OpenGL ES")
        config, count = P(), I()
        attrs = ints(0x3033, 0x0004, 0x3040, 0x0040,  # EGL_WINDOW_BIT, EGL_OPENGL_ES3_BIT
                     0x3024, 8, 0x3023, 8, 0x3022, 8, 0x3021, 8,
                     0x3032, 0, 0x3031, 0, host.NO)
        check(choose(display, attrs, ct.byref(config), 1, ct.byref(count)), "choose GLES3 window config")
        require(count.value == 1 and config, "no compatible GLES3 window config")
        expected_extent = window.check_hidden()
        surface = surface_for_hwnd(display, config, window.hwnd, ints(host.NO))
        check(surface, "create native window surface")
        extent = []
        for attr in (host.EGL_WIDTH, host.EGL_HEIGHT):
            size = I()
            check(query(display, surface, attr, ct.byref(size)), "query native surface size")
            extent.append(size.value)
        require(tuple(extent) == expected_extent, "window and EGL surface extent mismatch")
        context = context_for_display(display, config, None, ints(0x3098, 3, host.NO))
        check(context, "create GLES3 context")
        check(current(display, surface, surface, context), "make window context current")

        def draw(label):
            window.check_hidden()
            require(type(label) is int and 0 <= label <= 2, "label outside fixture renderer profile")
            require(current_context() == context
                    and current_surface(0x3059) == surface
                    and current_surface(0x305A) == surface,
                    "GLES must draw/read the owned window's current surface")
            for token in (0x8CA6, 0x8CAA):  # default framebuffer for draw/read
                fbo = I(-1)
                gl_get(token, ct.byref(fbo))
                require(fbo.value == 0 and gl_error() == 0, "default framebuffer not bound")
            frame = host.gl_capture(gl, label)
            require(frame.pop("pbuffer") == extent, "unexpected readback extent")
            require(frame["verified_pixels"] == 1024 and frame["rgba_sha256"] == ORACLE[label],
                    "independent GLES pixel oracle failed")
            check(swap(display, surface), "swap hidden owned window surface")
            window.check_hidden()
            # The graphics helper is host-only; guest provenance comes from the
            # separate signed DEX session that produced this scalar.
            require(frame.pop("guest") is False, "fixture graphics helper unexpectedly claims guest shaders")
            frame["shader_is_host_owned"] = True
            frame["apk_label"] = label
            return frame

        yield draw, [major.value, minor.value], extent
    finally:
        current(display, None, None, None)
        if context:
            destroy_context(display, context)
        if surface:
            destroy_surface(display, surface)
        terminate(display)
        release()


def run():
    kernel = ct.WinDLL("kernel32.dll", use_last_error=True, winmode=host.SYSTEM32)
    policy = bind(kernel, "SetDefaultDllDirectories", native.wt.BOOL, U)
    require(policy(host.USER_DIRS | host.SYSTEM32), "could not restrict process DLL lookup")
    paths = [host.trusted_dll(name) for name in host.PINNED]
    with os.add_dll_directory(str(host.ANGLE)):
        egl, gl = [ct.WinDLL(str(path), winmode=host.DLL_LOAD_DIR | host.SYSTEM32)
                   for path in paths]
        for dll, path in zip((egl, gl), paths):
            host.angle_paths(kernel, dll, path)
        with Session() as child, ClickWindow(kernel) as window:
            trace = [{"event": "initial", **child.receive()}]
            require(trace[-1] == {"event": "initial", "label": 0, "outcome": "initial"},
                    "wrong initial label or outcome")
            with native_frames(egl, gl, window) as (draw, version, extent):
                frames = [draw(trace[-1]["label"])]
                controls = (
                    ("other", 0, "wrong_view"), ("click", 1, "published"), ("pause", 1, "paused"),
                    ("click", 1, "dropped_paused"), ("resume", 1, "resumed"), ("click", 2, "published"),
                )
                for event, expected, expected_outcome in controls:
                    delivered = window.deliver(event)
                    require(delivered == event, "wrong fixture event delivered")
                    trace.append({"event": delivered, **child.command(delivered)})
                    label = trace[-1]["label"]
                    outcome = trace[-1]["outcome"]
                    require(label == expected and outcome == expected_outcome,
                            f"unexpected guest result after {delivered}: {(label, outcome)!r}")
                    if outcome == "published":
                        frames.append(draw(label))
                require(window.delivered == len(controls), "not all events came through our WndProc")
            child.finish()
    return {
        "apk_input": True, "apk_sha256": APK_SHA256, "persistent_rust_child_count": 1,
        "input": "synthetic WM_APP messages only on the fixture HWND",
        "window_surface": True, "window_visible": False, "surface_extent": extent,
        "pbuffer_fallback": False, "dwm_presentation_verified": False,
        "own_events": len(controls), "window_swap_successes": len(frames),
        "egl": version, "trace": trace, "frames": frames, "angle_sha256": host.PINNED,
    }


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
