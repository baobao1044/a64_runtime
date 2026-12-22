# Garden Tally: direct AArch64 native export diagnostic

This measures the actual 4,096-byte ARM64 `libgardentally.so` stored in the
original [signed, 28,198-byte APK](https://github.com/baobao1044/a64_runtime/actions/runs/50995929153/artifacts/17521135330).
The APK was compiled with preinstalled Android SDK 35, NDK r27d and SDK CMake
3.30.5 via AGP 8.6.1 / Gradle 8.7. See the
[original owned C++ source](https://github.com/baobao1044/a64_runtime/blob/68b9823fb58cb6cd201359947224ad93fad2d862/fixtures/garden_tally/app/src/main/cpp/gardentally.cpp)
and the build/source/signer verification receipts in the original download.
The runner verifies both immutable input hashes, before and after; neither
artifact is rebuilt, re-signed, or copied into this branch.

The ordinary checked guest ELF linker applies all relocations with its existing
modeled Bionic imports. No unresolved import is supplied by the diagnostic and
no library is loaded into the host process as native host code. The test calls
the export selected by library and symbol, using the real modeled `JNIEnv*` and
registered class handle even though the inspected leaf export only spills those
arguments. Original Clang code takes two signed 32-bit arguments in W2/W3 and
returns a signed 64-bit result in X0. Public arithmetic oracle: (2,3) → 35,
(3,3) → 42, (100000,100000) → 10001100000, (-5,3) → -14, cold (0,0) → 0,
then repeats (2,3). Each runtime verifies bounded bridge execution, no traps,
and unchanged mappings, RELRO and errno. The public DBT API separately replays
the same trap-free export on the same checked guest memory and arguments,
checks identical output, and reports its actual backend counters.

Extract the original Actions artifact ZIP, retain all its files together, and
run from the committed Wave 66 checkout with the pinned Rust toolchain:

```text
python -B fixtures/garden_native_probe/verify.py --artifact <original-artifact-dir> --proof <new-output-dir> --triple x86_64-pc-windows-msvc
```

Use `x86_64-unknown-linux-gnu` for the separate Linux interpreter measurement.
The direct test does not exercise Java, DEX-to-JNI dispatch, the Garden Activity,
Android signing on Linux, or a real Android device. The ordinary Windows
signed-APK launch is a separate comparison and remains unsupported at the
original floating-point DEX prototype; it is not replaced by this diagnostic.
