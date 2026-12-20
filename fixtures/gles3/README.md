# Headless Windows GLES 3 feasibility probe

This is a **host graphics test only**, not a guest EGL/GLES bridge, Android display server, APK run, windowed renderer or FPS benchmark. A separate Windows Python process opened a 32×32 EGL pbuffer (no visible window), compiled the checked-in GLSL ES 300 shader data, and drew one oversized triangle using `gl_VertexID`. A magenta-clear pixel tests the framebuffer readback before drawing; afterward all 1,024 RGBA pixels must match exact red/green/blue/yellow quadrants. `windows-proof.json` records the reproducible result.

Observed on this PC: EGL **1.5**, OpenGL ES **3.0**, GLSL ES **3.00**; hardware ANGLE D3D11 on **Intel UHD Graphics 620**, D3D11 driver `27.20.100.9664`. The probe explicitly requests hardware and does not substitute a software renderer. It does not measure or choose the Radeon adapter.

```powershell
python fixtures/gles3/probe.py
```

Requires a 64-bit Windows Python 3.8+ and the already installed, pinned ANGLE DLL pair in `C:\Program Files\Krita (x64)\bin`. Both files were Authenticode-valid (K Desktop Environment e.V.); version metadata reported ANGLE `2.1.0`, git `f2280c0c5f93+krita_qt5`. The probe checks that both files are x64 PE, checks their exact SHA-256, loads by absolute path with search restricted to the known installation directory and System32, and confirms both loaded modules' paths. It neither uses nor changes PATH, installs anything, nor copies the DLLs into the project. A different Krita/ANGLE build fails the hash check until explicitly reverified. This does not establish distribution rights or make Krita a product dependency.

Expected RGBA SHA‑256 for bottom-to-top `glReadPixels` rows: `f244dc2a7a61960cbad1f603961e4f324ec4f444367ca589744b3e60531f22e9`.
