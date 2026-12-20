# AArch64 architectural thread pointer smoke

This owned static ELF has only three instructions and one 12-byte RX load (file offset 0x1000, guest VA 0x420000). The ELF entry point is 0x420000. No imports, system calls, stack frame, dynamic loading, network or Android files are involved.

| PC | Word | Instruction |
| --- | --- | --- |
| 0x420000 | 0xd53bd040 | MRS X0, TPIDR_EL0 |
| 0x420004 | 0xb9400000 | LDR W0, [X0] |
| 0x420008 | 0xd65f03c0 | RET |

The 16-byte input records `tls42.bin` and `tls99.bin` are placed directly in **read-only guest memory** for this test. The first little-endian word is 42 or 99; the next word is nonzero (0xfedcba98) so a 64-bit load would be detected. Neither record is a real Android thread-control block.

The independent Unicorn verifier explicitly configures **architectural TPIDR_EL0** for two simultaneously live emulator instances. It maps the same code and both records at guest addresses **0x1_5000_0040** and **0x2_6000_0080**; each instance selects a different block. TPIDRRO_EL0 is deliberately pointed at the opposing block to distinguish the registers. Swapping the records without changing code gives four successful calls. Every full call reads exactly four bytes at its selected full-width guest address and stops after three instructions. Four one-short controls have the right W0 but remain at the RET address, not the completion sentinel.

```powershell
python -B fixtures/arm_tls/verify.py
python -B fixtures/arm_tls/verify.py --rebuild --unicorn
python -B fixtures/arm_tls/verify.py --unicorn --json
```

Verified on Windows with LLVM/LLD 23.1.3 and Unicorn 2.1.4. Both rebuilds matched the checked-in ELF and records byte-for-byte. `oracle.json` records the PC/X0 and memory read traces; the `llvm-*.txt` files capture static extraction.

The linker script intentionally emits **no PT_TLS** and no TLS sections/relocations. This proves only an architectural read of a per-instance **guest** numeric pointer plus an ordinary 32-bit guest memory read. Loading TLS templates, initial-exec/local-exec relocations, dynamic TLS and its ABI metadata, thread creation, and Android/Bionic integration are outside this gate. No host TLS descriptor, register or pointer is exposed.
