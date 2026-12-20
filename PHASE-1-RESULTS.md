# Phase 1 — verified on Windows x86-64
2026-12-18. First executable slice, not a complete emulator.

- Rust 1.100.0, x86_64-pc-windows-gnu.
- cargo fmt --all -- --check: pass.
- cargo clippy --offline --all-targets -- -D warnings: pass.
- cargo test --offline --release --all-targets: 23 passed, 0 failed (15 unit, 8 integration).
- cargo run --offline --release: interpreter=0; generated native Win64=0; countdown budget 12. Both reject budget 11.
- Independently verified fixture instruction encodings with LLVM's AArch64 assembler. This checks the bytes, not ARM execution; no real ARM or QEMU execution was used for this verification.
- Deliberate coverage: single X0 register, MOVZ, ADD/SUB immediate, CBNZ and RET boundary. Tests include exact budgets, forward/backward/self branches, invalid encodings and targets, and 64-bit wraparound. No benchmark, APK compatibility, memory emulation, or FPS measurements.
- Next milestone: broader register and flags semantics and guest memory with bounds/faults; independent AArch64 execution oracle before making correctness claims beyond this subset.

## Independent execution verification (added after the original baseline)
- 600/600 exact matches: Unicorn 2.1.4 AArch64 execution, Rust reference interpreter, and generated x86-64 on Windows. 382 normal returns, 218 instruction-budget exits.
- 12 LLVM-assembled fixtures x 5 initial X0 values x 10 budgets. No physical ARM execution.
- Reproduce on Windows with llvm-mc and Python Unicorn already installed: run cargo build --offline --locked --release --example oracle_driver, then python tests/oracle/oracle.py target/release/examples/oracle_driver.exe. These are optional test tools, not runtime dependencies.
