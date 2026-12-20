# Phase 5C: D8, multidex selection and relative ELF loading
- Windows release run: 294/294 passed, cargo test --offline --locked --release.
- D8 standard APK: answer=42 and control=-17 compared with JVM. This fixture has no launcher.
- Multidex example selects classes2.dex by class definition and runs its launcher to an SVG preview. Duplicate launcher is rejected and produces no frame. This does not implement cross-DEX calls.
- Owned LLVM AArch64 ET_DYN, R_AARCH64_RELATIVE: at biases 0x40000000 and 0x40100000, read pointers 0x40000218 and 0x40100218. Independently checked guest data and access rights. No instructions from this fixture entered.
- Split index is metadata only; neither signer checking nor APK installation.
- Next: linked DEX static ()I gate, linked call shared fuel, 42 / 99 and reversed ZIP. No Roblox run or anti-emulator bypass.
