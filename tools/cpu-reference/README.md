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
