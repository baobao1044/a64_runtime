# CPU reference checks on Linux x86-64

From the repository root, using Rust/Cargo 1.100.1:

```sh
CARGO_TARGET_DIR=target/cpu-reference cargo test --offline --locked --manifest-path tools/cpu-reference/Cargo.toml
```

The separate, unpublished `a64_cpu_reference_checks` test package compiles
five unchanged reference-interpreter modules directly from `src/`. It runs four
fixed fixtures: signed 16-bit stereo lane packing/unpacking, signed byte
threshold counts, signed widening sums across four and eight PCM lanes, and
signed quotient/remainder at two operand widths.
The widening test checks +65535 and -65537, scalar zeroing, and an overlapping
source and destination. The quotient/remainder test uses full-width literal results
to check truncation toward zero, zero-extension of W writes, and the final aliased
remainder write. The package has no external dependencies, build script,
or APK inputs, and it does not build or test the production crate.

These checks exercise the software reference interpreter on Linux x86-64, not
the Windows native translator, an Android device, or APK compatibility.

**Known limit (source inspection only).** For binary32 [FMAX](https://support.arm.com/documentation/111108/2026-09/SIMD-FP-Instructions/FMAX--scalar---Floating-point-maximum--scalar--) and
[FMIN](https://support.arm.com/documentation/ddi0602/2026-09/SIMD-FP-Instructions/FMIN--scalar---Floating-point-minimum--scalar--?lang=en)
with `FPCR.AH=0`, `FPCR.DN=0` and no invalid-operation trap, Arm gives priority to the first signaling NaN.
With quiet NaN A = `0x7fc00011` and signaling NaN B = `0x7f800022`,
the specified result is quieted B, `0x7fc00022`, in either order.
The [inspected scalar helper](https://github.com/baobao1044/a64_runtime/blob/dd96948d9bc427d672a739775f0d24b01b87427d/src/guest_dbt.rs#L946-L963)
instead selects A for (A, B), predicting `0x7fc00011`.
The [existing scalar test](https://github.com/baobao1044/a64_runtime/blob/dd96948d9bc427d672a739775f0d24b01b87427d/tests/stage2b_dbt_isa.rs#L2492-L2529)
pairs a signaling NaN with zero; the mixed pair above was not executed in this review.
