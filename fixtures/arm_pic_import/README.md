# Position-independent AArch64 data import

`libconsumer.so` is an owned shared-library fixture. It uses the existing `../arm_import/libprovider42.so` and `libprovider99.so` as alternative providers. Both advertise SONAME `libprovider.so`, and their readonly `guest_imported_u32` objects differ by one byte. No host shared-library loading, Android system files, installs or network are used.

The exported `read_imported_u32() -> u32` takes **no arguments**. It computes its GOT address from its own PC:

```asm
adrp x1, :got:guest_imported_u32
ldr  x1, [x1, :got_lo12:guest_imported_u32]
ldr  w0, [x1]
ret
```

LLVM/LLD preserves those four instructions with `--no-relax`. The function starts at ELF VA 0x10258, size 16, and encodes `90000081 f9418c21 b9400020 d65f03c0`. It is the only function in this ELF's executable segment. Unlike the earlier three-instruction ABI fixture, neither X0 nor X1 supplies a slot address.

| Metadata | New PIC value |
| --- | --- |
| Consumer SONAME | libconsumer.so |
| Sole DT_NEEDED | libprovider.so |
| RELA at ELF VA and file offset | 0x240 |
| Record | offset **0x20318**, info **0x0000000200000401**, addend **0** |
| Consumer GOT file offset | 0x318, eight zero bytes before linking |
| Consumer import | dynsym #2, GLOBAL/DEFAULT undefined OBJECT |
| Provider object | dynsym #1, GLOBAL/DEFAULT defined OBJECT, R-only VA 0x1fc, size 4 |

The oracle computes the same one bind as a loader, then enters the **unmodified code** with deliberately unrelated, unmapped poison values in X0 and X1. Unicorn observes the calculated eight-byte read at consumer bias + 0x20318 and four-byte read at provider bias + 0x1fc. At both bias orders, switching providers changes the result from 42 to 99 without changing the consumer. All four unlinked controls read the same zero GOT, then fault **on instruction three** while reading address zero.

```powershell
python -B fixtures/arm_pic_import/verify.py
python -B fixtures/arm_pic_import/verify.py --rebuild --unicorn
python -B fixtures/arm_pic_import/verify.py --unicorn --json
```

Verified using LLVM/LLD 23.1.3 and Unicorn 2.1.4 on Windows. Rebuilding in two fresh directories, once against each provider, produces identical consumer ELFs. See `llvm-readelf.txt`, `llvm-objdump.txt` and `oracle.json`. Consumer SHA-256: `7777bcd628c971e89ebbc7b036db0a51dc717a4e0b58fafea62ec18a1d41ab16`. The independent oracle verifies fixture semantics; it does not attest Rust integration or broader compatibility.
