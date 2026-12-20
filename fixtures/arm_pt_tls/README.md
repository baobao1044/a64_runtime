# Real AArch64 `PT_TLS` local-exec fixture

`reader.c` is freestanding **Clang C** with two ordinary `__thread volatile unsigned int` variables. The compiler emits native TLS, not emulated TLS or calls to an external resolver. LLD produces two static AArch64 **ET_EXEC** artifacts, `tls42.elf` and `tls99.elf`, differing in exactly one initializer byte at file offset **0x2000**. Their machine instructions are identical. The input object `tls42.o` is included to show the unresolved compiler relocations before static linking.

| Item | Guest VA | File offset | File size | Memory extent / alignment |
| --- | --- | --- | --- | --- |
| RX `PT_LOAD` | 0x430000 | 0x1000 | 40 | 40 / 4096 |
| RW template `PT_LOAD` | 0x440000 | 0x2000 | 4 | 20 / 4096 |
| `PT_TLS` (R) | 0x440000 | 0x2000 | 4 | 20 / 32 |
| `.tdata` / `tls_initialized` | 0x440000 | 0x2000 | 4 | TLS symbol offset 0 / alignment 32 |
| `.tbss` / `tls_uninitialized` | 0x440010 | NOBITS | 0 | TLS symbol offset 16, 4 bytes / alignment 16 |

The TLS template copies four bytes, then zero-fills sixteen bytes: a twelve-byte gap and the four-byte `.tbss` symbol. The ELF template VMA is **not** the thread register value. The oracle creates a separate private TLS block for each selected **guest** TP.

## Variant 1 placement and code

The [Arm AArch64 ELF System V ABI, §§10.4 and 10.7](https://github.com/ARM-software/abi-aa/blob/main/sysvabi64/sysvabi64.rst) specifies a 16-byte TCB followed by alignment padding before the executable block. For this ELF, `PAD=(p_vaddr-16) mod p_align=16`. Therefore the copied block starts at **TP+32**, and its zero-filled symbol is at **TP+48**. These are the offsets actually written into the instructions by LLD, consistent with [LLD's AArch64 TPREL layout calculation](https://github.com/llvm/llvm-project/blob/main/lld/ELF/InputSection.cpp).

Both leaves are five instructions: `MRS X8,TPIDR_EL0; ADD X8,X8,#0,LSL #12; ADD X8,X8,#low; LDR W0,[X8]; RET`. The initialized reader is ELF entry **0x430000** and uses low immediate 32. The zero-filled reader starts at **0x430014** and uses 48. The first word is `0xd53bd048`; the differing low ADD words are `0x91008108` and `0x9100c108`. Clang's object contains two real pairs of `R_AARCH64_TLSLE_ADD_TPREL_HI12` and `R_AARCH64_TLSLE_ADD_TPREL_LO12_NC`; the [Arm ELF specification](https://github.com/ARM-software/abi-aa/blob/main/aaelf64/aaelf64.rst) defines those relocation families. Static linking consumes all four relocations. Neither executable has imports, a dynamic table, or runtime relocations.

## Reproduce and verify

```powershell
python -B fixtures/arm_pt_tls/verify.py
python -B fixtures/arm_pt_tls/verify.py --rebuild --unicorn
python -B fixtures/arm_pt_tls/verify.py --unicorn --json
```

The verifier reconstructs the private block directly from program headers and symbol offsets, checks two byte-identical clean builds, checks Clang's object relocation records, and executes the exact linked code in Unicorn. At each of two >4-GiB guest TPs the initializer selects the matching 42/99 file. The BSS leaf reads zero and then reads a sentinel only after the oracle changes that instance's private block. Both leaves read exactly four bytes. A four-op budget reaches the final RET address but does not return. `oracle.json` records the 14 result/budget/zero-fill traces. LLVM/clang/LLD 23.1.3 and Unicorn 2.1.4 were used on Windows.

The TCB area is inert zero-initialized scratch; no DTV lookup is performed by these local-exec leaves. The compiler target is **AArch64 GNU/Linux System V**, not Android-specific Bionic TLS. This does not establish Android TCB slots, dynamic TLS, thread creation, or production Rust loader support. No host thread register, machine identity or third-party code is accessed.
