# Signed D8 click APK to hidden EGL window proof

Run on this Windows checkout with the Rust release CLI already built and the
same pinned ANGLE DLLs as the existing host GLES probes:

~~~powershell
cargo build --locked --offline --release
python -B fixtures/gles3_click_window/probe.py
~~~

Only the fixed, locally built target/release/a64_runtime.exe is launched as
one console-hidden child with no shell. Its input is the checked-in,
SHA-256-pinned owned APK in ../signed_click, and the CLI verifies its signature
before running the guest. Pipe lines, count, and wait times are bounded. The
helper checks the child's exit code, last-line contract and EOF after quit.
Neither the APK nor the child chooses any host path, window, DLL or shader.

The probe sends six private synthetic Win32 WM_APP events only to its own
hidden 32x32 HWND. The WndProc records each bounded event. It does not directly
paint or calculate labels. Each accepted event goes through the same Rust
process and its same APK session. The fixture checks this trace:

| Test event | Guest label | Rust outcome |
| --- | ---: | --- |
| Start | 0 | initial |
| Wrong view | 0 | wrong_view |
| Click | 1 | published |
| Pause | 1 | paused |
| Click while paused | 1 | dropped_paused |
| Resume | 1 | resumed |
| Click | 2 | published |

The initial label and two newly published labels from the Rust pipe are passed
directly as uniforms via a fixed host GLSL ES 300 shader. The renderer reads
and verifies all 1,024 RGBA8 pixels for each of the resulting 0, 1, 2 frames,
then successfully swaps the same hidden HWND's native EGL window surface.
Mode 1 swaps red and blue; mode 2 shifts the vertical cut from x=16 to x=8.
A fixed oracle tests the exact pixel SHA-256, not just whether hashes differ.
See windows-proof.json for the report from two identical runs. Both prior
GLES probes are untouched and no pbuffer path is available here.

This is host synthetic event → guest DEX state/callback → a fixed host shader.
It is not actual mouse/keyboard input, Android GLES API implementation,
Android window rendering, DWM display of the hidden frames, or a performance
claim. No global input or foreign window is used.
