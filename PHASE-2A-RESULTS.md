# APK method execution — Windows smoke milestone

- Fixture: fixtures/smoke/smoke.apk; owned, reproducibly generated; Android binary manifest, DEX 035, unsigned, no launcher activity.
- Fixture SHA-256: 123edbd2410b8688bf5c22888f4ed4297a48209068395cea358afd8c56da7f33.
- CLI: cargo run --offline --locked --release -- apk-smoke fixtures/smoke/smoke.apk.
- Result: Rust runtime safely reads stored classes.dex, resolves Lcom/example/smoke/Smoke;->answer()I and executes its Dalvik integer bytecode; returns 42 (6 × 7).
- Release suite: 56 passed, zero failed (44 unit, 4 APK integration, 8 A64 integration). APK tests cover wrong class/method, truncated download, and instruction budget.
- Independent verifier: Python zipfile checks archive integrity; Androguard verifies binary manifest and disassembles the method. These are development-only tools.
- Read-only ELF inspector also matched llvm-readelf on authentic LLVM-linked ELF samples; ELF code execution belongs to the next milestone.
- NOT demonstrated: Android OS installation, activity launch, UI, third-party APKs, native JNI, APK signature verification, DEFLATE, or performance.
