# Owned AArch64 math-to-software-pixel pipeline

`paint_one_frame` is ordinary freestanding Clang AArch64 C. It calls
`sinf`, passes the actual S0 result into `fmodf` with a fresh S1 divisor,
and uses the actual second S0 result as the red input to `glClearColor`.
It clears a software pbuffer, reads all four pixels via `glReadPixels`,
and captures both math results for separate checks. The linked calls
are real ELF PLT calls. The harness never writes either result or color.

For phase 0.5 and divisor 0.25, the independently rounded
`sin(0.5)` is about 0.47942555, with remainder about 0.22942555. For RGBA
(0.22942555, 0.5, 0.875, 1) the software RGBA8 oracle is
(59, 128, 223, 255). Phase −0 produces two bit-exact negative zeros
and a separate (0, 64, 32, 128) frame. Observed outputs from the three
original individual modes differ on the first frame. Guard bytes,
a zero-instruction refusal, unrelated legacy scalar/texture behavior,
and unchanged individual modes are checked.

The new explicitly named constructor selects just the existing
`sinf`, `fmodf`, and `glClearColor` conventions. No automatic ABI
selection, default import change, extra GLES FP mode, or APK dispatch
is enabled. This is not an Android, visible window, GPU, ANGLE, full
libm or GLES conformance test.

Run from the branch with a clean separate Wave72 checkout, Clang/LLD and
LLVM objdump on PATH, and the pinned Rust host toolchain. Comparison also requires the original
host compiler/linker build (same produced ELF size and SHA-256). Pass the
appropriate tested target triple and a fresh directory outside both
checkouts:

```text
python -B fixtures/arm_fp_composition/probe.py --baseline ../wave72-clean \
  --triple x86_64-unknown-linux-gnu --out ../fp-proof --compare-current
```

The fixture driver hashes and uses the same once-compiled ELF in both
runs per host. The proof separates native Win64 DBT from Linux reference
interpretation. See [Arm AAPCS64](https://github.com/ARM-software/abi-aa/blob/main/aapcs64/aapcs64.rst)
for register conventions.
