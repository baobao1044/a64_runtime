# Native bridge control fixture

This project-authored AArch64 assembly and linker script are released under CC0-1.0. The checked-in ELF is a **callable pure function** for testing the native bridge. It is not a Linux program that exits via syscall, an Android APK, or an Android shared library. Do not launch it as a host process. The caller provides the return destination (the restricted Rust runtime models return as completion). There are no syscalls, data accesses, external imports, or relocations.

## Reproduce (PowerShell in this directory)

    .\build.ps1
    llvm-readelf -h -l -S -r .\countdown.elf
    llvm-objdump -d .\countdown.elf
    python .\verify.py
    python .\verify.py --unicorn

LLVM tools must already be on PATH. Only the last command requires the optional external Unicorn Python package. Verified with LLVM/LLD 23.1.3 and Unicorn 2.1.4. On the tested toolchain the second rebuild was byte-identical (4,328 bytes, SHA-256 38ff2318375513294b12f164117a9a97a515731cf6160e6831e8d861af8d978a).

## Expected behavior

One RX PT_LOAD maps file offset 0x1000 to VA 0x400000, exactly 20 bytes, alignment 4096. The ELF's entrypoint sets X0 to five, decrements it five times using SUB/CBNZ, adds 42 and returns. Exact budget is 13 executed instructions: one MOVZ + ten loop instructions + one ADD + one RET. After twelve instructions X0 already equals 42 but PC still points to RET (0x400010); that is **not** a successful return. On the thirteenth instruction Unicorn jumps to its caller-provided stop marker at 0x400100. The verifier checks the ordered trace, not only the return register.