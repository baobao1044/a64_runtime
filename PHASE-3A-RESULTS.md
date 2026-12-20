# Expanded ARM64 interpreter and guest memory
- 142 tests passed in Windows release (111 unit, 31 integration). Strict Clippy passed.
- Two real LLVM-assembled ARM64 fixtures match Unicorn on all 31 X/W register views, PC, SP, NZCV, and 16 bytes of guest memory; retire in 18 and 11 instructions. All 29 shorter fuel cut points resume to the same final state. Ordinary unmapped/denied memory accesses leave architectural state intact.
- Guest memory tracks read, write and execute separately and rejects disallowed partial writes. Reference core now implements multiple registers and a limited load/store and arithmetic subset, not full ARM64.
- CLI cargo run --offline --locked --release -- elf-state fixtures/native/countdown.elf verifies a static ELF mapped by PT_LOAD and executed through the stateful interpreter, returning 42 in 13 instructions.
- Reproduce independent results: python fixtures/arm_state/verify.py (requires already installed LLVM and Unicorn). No physical ARM test. Expanded ops are not yet JIT-compiled. No app compatibility or performance claims.

