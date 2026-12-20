# Phase 5E: execute a relocated native pointer read
313/313 Windows release tests; strict library Clippy passed.
- Tiny owned LLVM AArch64 ET_DYN binaries differ by one payload byte. They have a real RELA and an exported three-instruction load/load/RET routine. The Rust interpreter returned 42 and 99 at three bases including above 4 GiB.
- 2 steps stop at RET without returning; 3 steps retire the entire function. Unicorn independently reproduced the positive outcomes at two bases and read fault without the relocation at both.
- Entry and single relative record are validated; exact limited leaf profile only. No host guest-code execution, no general linker, no app installation, no Roblox execution.
- Next: javac/D8 launcher plus TextView render through APK preview; continue legitimate supported path only.
