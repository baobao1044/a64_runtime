# CPU reference checks on Linux x86-64

From the repository root, using Rust/Cargo 1.100.1:

```sh
CARGO_TARGET_DIR=target/cpu-reference cargo test --offline --locked --manifest-path tools/cpu-reference/Cargo.toml
```

The separate, unpublished `a64_cpu_reference_checks` test package compiles
five unchanged reference-interpreter modules directly from `src/`. It runs two
fixed fixtures: signed 16-bit stereo lane packing/unpacking and signed byte
threshold counts. It has no external dependencies, build script, or APK
inputs, and it does not build or test the production crate.

These checks exercise the software reference interpreter on Linux x86-64, not
the Windows native translator, an Android device, or APK compatibility.
