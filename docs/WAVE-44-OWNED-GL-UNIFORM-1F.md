# Owned software scalar float uniform

`BionicJniBridge::link_with_aapcs64_gl_uniform_1f` adds exactly one
guest PLT import for an explicitly selected owned ELF. It is unavailable
to the default linker, existing float opt-ins, APK paths and
`eglGetProcAddress`. Signed W0 provides the location, S0 provides the
float, and an unrelated W1 value is neither argument.

The owned path stores a finite scalar float in the existing software
program, validates the current linked program and the location's
declared model type, and doesn't reinterpret an integer or array
location. A missing location (-1) is a no-op when a program is active;
other unhandled cases set the bridge's invalid-operation error without
changing the uniform. Rebind the program explicitly after relinking,
because the existing model creates a new executable. The entry is
software-only and does not add driver support, GLES-wide support, or
a new GLSL parser. It uses the current declaration/location model,
not a compiler's active-uniform liveness analysis.

The software draw path does not consume this scalar store. The
evidence is exact typed state, not a changed pixel. The independently
compiled AArch64 C fixture makes real modeled EGL context, shader,
program, location and uniform calls. Two separately linked programs
keep distinct states: +0.25 and signed -0, followed by -2.5 on the
explicitly rebound executable. Error controls include no active
program, wrong type, a one-element array, negative/out-of-range
indices, nonfinite input, and relink/delete. The unmodified Wave 42
library must report `glUniform1f` unresolved from all four existing
link modes with the same compiled ELF. Previous GLES and `sinf`
regressions run separately.

To reproduce with the same public baseline in its own clean checkout,
use official Clang/LLVM objdump, LLD (or the pinned Rust toolchain's
LLD), and Rust 1.100.1 for your host:
```text
python -B fixtures/arm_egl_uniform_1f/probe.py --baseline PATH/TO/WAVE42 --triple x86_64-pc-windows-msvc --out proof.json
```
On Linux use `x86_64-unknown-linux-gnu`: it's the portable interpreter,
not an independent native backend. The proof reports counts and SHA-256
for the exact owned ELF used per host.
