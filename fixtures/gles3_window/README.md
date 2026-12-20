# Hidden Win32 EGL/GLES 3 surface and event proof

Windows host-only proof: **no APK input, Android lifecycle, pbuffer fallback,
visible window, or desktop presentation claim**. Run from the project root
with the compatible 64-bit Windows Python used by the pbuffer probe:

~~~powershell
python -B fixtures/gles3_window/probe.py
~~~

The probe uses the existing readback helper and GLSL ES 300 shaders in
../gles3, but not its pbuffer or main functions. It verifies the pinned exact
x64 ANGLE DLLs in the existing Krita installation and their loaded paths.
The process DLL search allows only its verified installation directory and
System32; no PATH or system configuration is modified.

The probe registers a temporary process-owned class and creates a regular 32x32
hidden top-level HWND (without WS_VISIBLE, with no ShowWindow call). It checks
the HWND belongs to the current process and thread and stays hidden. The only
surface constructor is eglCreateWindowSurface. Readback checks EGL/native
client pixel extents, current read/draw surfaces and the default GL framebuffer.
The shader renders two RGBA8 frames, all 1,024 pixels checked by readback
before each successful eglSwapBuffers.

Between frames a private WM_APP+1 message goes to that exact HWND only.
The probe dispatches just that window's event, and its WndProc updates the
palette uniform from 0 to 1. The vertical cut remains x=16. This uses no
global mouse/keyboard input, no broadcast and no foreign window. The EGL
resources and HWND are destroyed even on error.

On this PC the reference run used ANGLE hardware D3D11 on Intel UHD 620
(driver 27.20.100.9664), EGL 1.5 and OpenGL ES 3.0. See windows-proof.json for
the recorded apk_input=false, window_visible=false, pbuffer_fallback=false,
two successful swaps and one dispatched event. Expected SHA-256:

- Before event: f244dc2a7a61960cbad1f603961e4f324ec4f444367ca589744b3e60531f22e9
- After event: 8d51ceabf2cf428cd958f414ef3235a2b05dddf6d550c2c2013b022592f6c977

Window-surface swap success does not prove that the hidden frame was shown by
the Windows desktop compositor. This is not a performance benchmark.
