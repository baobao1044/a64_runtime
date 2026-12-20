# Cross-library AArch64 data import

These first-party, unsigned shared objects exercise one real linker-emitted `R_AARCH64_GLOB_DAT`, without a platform linker or guest OS. They are not APKs or generic Android libraries.

- `libconsumer.so` declares exactly one `DT_NEEDED`, `libprovider.so`. Its sole explicit-addend relocation is at file offset/ELF VA **0x240**. `r_offset=0x20320` (consumer GOT slot, initially zero), `r_info=0x0000000200000401` (consumer dynamic symbol index **2**, relocation **1025**), `r_addend=0`.
- Consumer dynamic symbol 2 is an undefined GLOBAL/DEFAULT OBJECT named `guest_imported_u32`. The provider defines that exact name as GLOBAL/DEFAULT OBJECT at its own dynamic symbol index **1**, ELF VA **0x1fc** in R-only data, four bytes. The resolved guest pointer is **provider_bias + 0x1fc**, written at **consumer_bias + 0x20320**.
- `libprovider42.so` and `libprovider99.so` are alternate fixtures with the **same SONAME** `libprovider.so`. Supply exactly one. They have no dependencies or relocations and differ by one byte only, the object value at offset 0x1fc. Both images use SysV DT_HASH, three separate R/RX/RW load segments, no RELRO, no dynamic initializers, and no platform imports.
- The exported consumer function `read_imported_u32` at ELF VA **0x10258** takes the **consumer GOT slot address** in X0, not the provider address. It loads the relocated word into X1, reads the provider's 32-bit value via X1 into W0, and returns through X30 in exactly three instructions. The local `got_anchor` emits genuine AArch64 GOT references so LLD generates the real dynamic relocation. The baseline does not execute that routine or depend on ADRP support.

| Consumer bias | Provider bias | Consumer GOT slot | Resolved provider pointer |
| --- | --- | --- | --- |
| 0x40000000 | 0x40100000 | 0x40020320 | 0x401001fc |
| 0x40300000 | 0x40200000 | 0x40320320 | 0x402001fc |

## Verification

From the project root, with LLVM 23.1.3 on PATH and Unicorn 2.1.4 for the optional instruction oracle:

```powershell
python -B fixtures/arm_import/verify.py
python -B fixtures/arm_import/verify.py --rebuild --unicorn
python -B fixtures/arm_import/verify.py --unicorn --json
```

The harness checks actual dynamic entries, reads both dynamic symbol tables, resolves the owned symbol by name, and stages the one computed relocation in Unicorn guest memory. Segment permissions are then finalized. Each provider returns its value at each pair of biases. Without linking, both pairs and both providers fault on the second instruction, a read from address zero. `oracle.json` records all eight independent cases; `llvm-*.txt` records the relevant tool output. Two clean rebuilds produced the same bytes as the checked-in files.

The verifier accepts only the three pinned fixture files and uses no host loader, no native execution and no external binaries. This proves fixture semantics, not Rust linker integration, system-library compatibility or arbitrary ELF loading.
