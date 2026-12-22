# Signed owned APK: JNI integer width and session isolation

This Windows x64 Release test uses the unchanged Wave 16 runtime and original
`fixtures/signed_click_arg_jni/click-arg-jni.apk`, 12,580 bytes, SHA-256
`318f5e14ea35953cf045f59ae73b65d2fbdab84e07b32d1da054cceff15f5f61`.
It exercises the signer-pinned launcher, real D8 count field, packaged AArch64
consumer/PLT/provider, and signed decimal text committed by the DEX callback.
No Android device, NDK rebuild, package/signing changes, or host JNI stub is
used. The fixture was previously compiled from javac/D8 and LLVM AArch64
assembly; it is not a fresh AGP/NDK application.

* Session A drives the real count from 0 to 65,537. The report includes inputs
  and displayed outputs around 127/128, 255/256, 32,767/32,768 and
  65,535/65,536, including native results crossing 16-bit boundaries. On each
  marked transition it deliberately exhausts the callback budget, checks that
  no state was published, and retries with the normal budget.
* Independently launched B waits at its own count 2 while A advances on the
  other host thread. An independent cold launch C starts at zero. B continues
  without changing A/C and continues again after A/C close. This tests models
  hosted in one process on two host threads, not native guest TLS or a general
  multithreaded Android lifecycle.
* The old signed CLI and tests remain the baseline. This does not replace
  the existing extracted DEX/ELF negative and i32-extreme unit test. The
  immutable signed APK starts at zero; it does not provide a signed negative
  caller in this bounded test. A new signed SDK/NDK app would need a distinct
  reviewed admission path, not changes to the existing fixture’s signer gate.

Run from the Wave 20 checkout in an authorized Windows x64 Rust environment:

    cargo +1.100.1-x86_64-pc-windows-msvc test --offline --locked --release --test signed_click_arg_jni --test signed_jni_plt --test owned_signed_jni_width -- --nocapture

The hosted workflow instead overlays only the test file on the exact Wave 16
checkout and verifies that the runtime source, executable and APK do not
change. The artifact contains observed integer samples, provenance and
rollback checkpoints, not guest pointer values or raw service logs.
