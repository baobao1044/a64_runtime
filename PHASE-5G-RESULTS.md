# Phase 5G: guest-fed GLES3 proof and two-library ELF data import

Windows release 331/331, strict library Clippy passes.

- Native: real LLVM AArch64 consumer DT_NEEDED and single GLOB_DAT resolve to either provider, based on symbol metadata and disjoint guest mappings. Guest interpreter loads through the GOT, reads 42 or 99, and returns after three instructions. Two bias orders matched Unicorn; two-step budget stops at RET. A narrow typed data import, not general Android/Bionic. Fixture makes host pass slot address; next probe computes it within ARM64 code.
- GLES3: five ordinary D8 APKs return controls 0..4 via Windows Rust CLI. Host probe renders valid words through real local Intel UHD 620 GLES3/ANGLE, with distinct actual 1,024-pixel RGBA readbacks matching CPU oracle hashes. Invalid 4 fails before rendering. Local optional dev probe, host-owned shader and no Android window; no production toolkit dependency.
- Reproduce graphics: cargo build --offline --locked --release; python -B fixtures/gles_bridge/verify.py
- Reproduce native: cargo test --offline --locked --release --test elf_import_smoke; cargo test --offline --locked --release --lib import_exec
- Roblox has not run. Continue with an owned position-independent ELF and a legitimate signed APK set plus window/input milestones.
