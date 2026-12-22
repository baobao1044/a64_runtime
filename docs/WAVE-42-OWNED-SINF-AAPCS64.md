# Owned AArch64 `sinf` argument and return

The [Arm procedure call standard](https://github.com/ARM-software/abi-aa/blob/main/aapcs64/aapcs64.rst#result-return)
returns a scalar float in the register that passes such an argument:
`sinf(float)` consumes and produces S0. The original modeled import
instead consumes W0 bits and returns result bits through X0. The
existing explicit GLES float modes preserve S0 through traps but
do not write a libm result into it.

The new `BionicJniBridge::link_with_aapcs64_sinf` constructor is opt-in
for an owned DSO. It chooses the ordinary ABI only for modeled
`sinf`, leaves X0 alone for that call, and shares the existing
FP bank within the guest call. This is not selected by the default
link, APK paths or either prior GLES opt-in. No other libm signature,
APK policy, or host-to-guest call ABI changes.

Run with a clean candidate, a disposable second checkout at Wave 37
(`855f1635e6dfe4f0f1d2b6f3bde434d68b85e232`), official Clang with
AArch64 support, LLVM objdump, LLD (or the Rust toolchain's LLD), and the
pinned Rust 1.100.1 host toolchain:
```text
python -B fixtures/arm_libm_sinf/probe.py --baseline PATH/TO/WAVE37 --triple x86_64-pc-windows-msvc --out proof.json
```

On Linux use `x86_64-unknown-linux-gnu`; that tests the portable
interpreter only. The same per-host ELF is used twice. The runner
verifies the regular `sinf@plt` call sites, explicit S0 input and
readback, and a different value left in W0. Only a temporary
`cfg(test)` observer is added to the baseline checkout and it is
removed automatically. That observer uses the old mixed GLES
selector to isolate the missing S0 result from the absence of an FP
bank. Signed zeros are checked bit-exactly; rounded binary32 ±π/2
must produce ±1 within one ULP. A second call consumes the first
call's S0 result. Baseline and candidate also check the existing
legacy W0 convention and an unchanged `cosf` control.

This checks float register interoperability and selected numerical
values, not every rounding mode, errno/FP exception, alternate math
operation, or general APK compatibility. A Win64 native claim needs
actual counters; Linux is reported separately.
