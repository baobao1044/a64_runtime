# Owned AArch64 software EGL pbuffer

Wave 27 runs an owned 18-instruction AArch64 batch-call routine
(`fixtures/arm_egl_pbuffer/batch.S`) through the actual Wave 23 guest
bridge, not a host caller invoking each trap directly. The fixture reads a
fixed list of guest-memory records, calls only the allowed EGL/GLES trap
addresses using guest BLR, and writes each returned value to guest memory.
It uses the existing owned ELF for initial guest memory setup; that ELF's
function bodies are not run. Where available, preinstalled LLVM independently
reassembles and verifies every fixture byte.

The independent full-RGBA oracle reads rows in increasing **guest y**. Codes
represent literal bytes: K=[0,0,0,0], R=[255,0,0,255], B=[0,0,255,255],
G=[0,255,0,0], W=[255,255,255,255].

| Readback | First row | Second row | Third row |
|---|---|---|---|
| Original 5×3 pbuffer, scissored color clears | RRRRR | KGGKW | BBBBB |
| After rejecting a zero-width pbuffer request | RRRRR | KGGKW | BBBBB |
| Fresh 3×2 pbuffer before painting | KKK | KKK | |
| After scissored clears on 3×2 | BWB | BWG | |

All writes stay inside the exact output buffers. The test explicitly
disables the old scissor before replacing the pbuffer and checks the
new extent, not an implicit reset of all modeled GL state. It observes two
successful **modeled** swaps, not compositor presentation. It tests the
bridge's integer-register float-bit convention for clear color, not the
standard AAPCS64 floating-point call ABI. Readback is origin-zero,
RGBA/unsigned byte for the full modeled pbuffer; no other format or subrect
support is implied.

Windows Release must measure actual Win64 JIT entries with zero interpreter
fallback for the guest routine. Linux Release must measure only the portable
reference interpreter. Both platforms must report 821 retired guest
instructions and 63 modeled calls. No ANGLE, driver dependency/download,
visible surface, Android execution, vendor APK, device, or performance
benchmark is involved.

Replay from the Wave 27 checkout after the pinned host Rust is available
(use x86_64-pc-windows-msvc on Windows x64):

    python -B fixtures/arm_egl_pbuffer/probe.py --triple x86_64-unknown-linux-gnu --out /new/path/observations.json
