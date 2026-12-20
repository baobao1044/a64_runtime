# Phase 6C: native dependency call and signed APK-to-JNI bridge

Windows 390/390 release, cargo fmt check and strict library Clippy pass.
- Genuine LLVM program: ARM64 consumer BL hits ordinary local PLT, ADRP/LDR/ADD/BR loads JUMP_SLOT resolved before guest exposure, provider performs MOVZ/RET, consumer restores LR and SP. Native interpreter returns 42/99 in 12 steps; 11 stops before final RET. Owned multi-bias proof matches Unicorn.
- Signed D8 APK authenticates v2, checks precise (I)I native declaration and bytecode call, opens exactly two checked ARM64 members and enters the standard JNI export. The DEX operand 37 maps to W2; provider temporarily returns independent constant 42/99 (different provider bytes). Wrong export signed with the same key rejects after integrity. No real JNI environment handles or Android OS.
- Signed raw assets: direct stored base leaf and DEFLATE split leaf accepted; A/B controls yield their own bytes. Nothing extracted to host files. No resources.arsc or AssetManager implementation.
- Reproduce: cargo test --offline --locked --release --test signed_assets --test signed_jni_plt; cargo test --offline --locked --release --lib function_import_exec.
- Next: standard APK Activity itself uses JNI scalar to draw a TextView, and optional Win32/ANGLE target-window proof. Roblox has not run.
