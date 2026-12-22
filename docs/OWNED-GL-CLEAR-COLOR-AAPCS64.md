# Owned AArch64 glClearColor ABI control

An ordinary AArch64 caller passes four `float` arguments in S0–S3, the low
32 bits of V0–V3 ([AAPCS64, parameter-passing rule C.1][abi]). The synthetic
`BionicJniBridge::link` and `from_linked` bridges use the low 32 bits of
X0–X3 for the modeled `glClearColor` trap. That legacy path is unchanged,
including existing APK entry points.

For a deliberately selected owned ELF, use
`BionicJniBridge::link_with_aapcs64_gl_clear_color(&dsos)`. That bridge's
`glClearColor` import reads S0–S3 from the guest context that executed the
ELF code. FP/SIMD state is per guest execution and retained across that
execution's trap slices. Even four zero arguments come from the guest S
registers, not a GPR fallback. Other modeled trap signatures are unchanged.

With Clang and LLD (the pinned Rust toolchain's bundled LLD is also accepted):

```sh
python -B fixtures/arm_egl_clear_color/probe.py --triple x86_64-unknown-linux-gnu --out wave28.json
```

On Windows x64 substitute `x86_64-pc-windows-msvc`. The probe verifies Clang's
AArch64 lowering, links the owned C ELF and executes it in both modes. On an
actual modeled 2x2 software pbuffer, `(0.25,0.75,1.25,-0.5)` must return RGBA
`[64,191,255,0]`, and four zero floats must return transparent black. The
legacy bridge must produce opaque red and white from conflicting GPR values
in the same ELF. A third call preserves the C guest's callee-saved FP values
over a modeled `glGetError` trap and must produce `[255,32,0,128]`. The
probe checks all pixels and buffer guards, records fixture hashes and CPU DBT
counts, and reruns the unchanged Wave 27 software fixture.

This is not a general C FFI or GLES ABI conversion. It does not test Android,
ANGLE, native GPU execution, a visible surface, an APK, or a device. Windows
native entries measure only translated guest CPU blocks; Linux interprets.

[abi]: https://github.com/ARM-software/abi-aa/blob/main/aapcs64/aapcs64.rst#parameter-passing-rules
