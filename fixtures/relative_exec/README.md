# Executable AArch64 RELATIVE relocation fixtures

Two project-owned, 2,040-byte AArch64 ET_DYN shared objects. They have no platform imports, constructors, TLS, system calls, host callbacks, or ELF entry point. They prove one loader operation, not a runnable Android app.

The exported `read_relocated_u32` takes the guest pointer-slot address in X0. It loads the relocated pointer into X1, loads the pointed 32-bit value into W0, and returns through X30 after exactly three instructions:

```asm
ldr x1, [x0]
ldr w0, [x1]
ret
```

| Item | ELF VA | File offset | Permission |
| --- | --- | --- | --- |
| `read_relocated_u32` | 0x10254 | 0x254 | RX |
| `guest_pointer_slot` | 0x20260 | 0x260 | RW, not X |
| Local `payload` | 0x250 | 0x250 | R |
| Sole RELA record | 0x238 | 0x238 | R |

The linker emits one symbol-free `R_AARCH64_RELATIVE`, `r_offset=0x20260, r_info=0x403, r_addend=0x250`. The slot begins as eight zero bytes; mapping at bias B should write B + 0x250 at B + 0x20260. At biases 0x40000000 and 0x40100000, X1 becomes 0x40000250 and 0x40100250 respectively. The oracle's return sentinel is 0x70000000.

The ELFs differ by exactly one byte, at file offset 0x250. Function bytes, protections, and relocation metadata are identical. `librelative42.so` returns 42; `librelative99.so` returns 99. Leaving the slot zero triggers a four-byte read fault at address zero in the second instruction. GNU_RELRO is deliberately absent.

## Verify and rebuild

From the project root:

```powershell
python -B fixtures/relative_exec/verify.py
python -B fixtures/relative_exec/verify.py --rebuild --unicorn
python -B fixtures/relative_exec/verify.py --unicorn --json
```

The base check pins input bytes and independently inspects ELF metadata and machine words. `--rebuild` requires two identical builds per variant and cross-checks with llvm-readelf. `--unicorn` stages guest bytes and one relocation, seals segment permissions, and checks the two values at two biases. It also exercises all four unpatched negative controls. Guest code is never run as a host library.

Verified using LLVM/LLD 23.1.3 and Unicorn 2.1.4 on Windows. See `oracle.json` for the eight outcomes and `llvm-readelf.txt` / `llvm-objdump.txt` for independent tool output. This oracle does not replace Rust integration tests.

```text
3a2da4433a97be62959acfbc92d99c3f719381adcb7ce0ad67b7486ab6bbd12f  librelative42.so
f28695182054d1cc3c21de99c24d56e8b1a69945126dd83e42d8b12c8656ab4a  librelative99.so
```
