# AArch64 function import through a normal PLT

These three project-owned shared objects use a genuine LLVM/LLD-produced `DT_NEEDED` and `R_AARCH64_JUMP_SLOT`. There is no Android image, host libraries, network, or arbitrary symbol lookup. They are not APKs.

- `libconsumer.so` declares one dependency, `libprovider.so`. Its public `call_imported_u32()` entry is at ELF VA **0x10258**, size **24**, and accepts no arguments. It saves X30 in a 16-byte stack frame, executes architectural `BL` to the ordinary PLT entry, restores X30 and SP, then returns.
- The generated symbol PLT entry at **0x10290** runs `ADRP X16; LDR X17,[X16,#0x378]; ADD X16,X16,#0x378; BR X17`. PLT0 at **0x10270** is present but never runs on the bound path. In particular its `STP` and `NOP` are not needed to execute this bound fixture; the new unconditionally used control-flow ops are `BL` and `BR`.
- `DT_JMPREL = 0x240`, `DT_PLTRELSZ = 24`, `DT_PLTREL = 7 (RELA)`, `DT_PLTGOT = 0x20360`; there is no ordinary `DT_RELA`. The sole row is `r_offset=0x20378`, `r_info=0x0000000200000402` (dynamic symbol #2, relocation 1026), `r_addend=0`.
- `.got.plt` is RW/non-X, file offset 0x360, ELF VA 0x20360, size 32. Its first 24 bytes are zero. The slot at file offset 0x378 initially contains the **relative ELF VA 0x10270** of the PLT0 stub. Eager binding replaces it with **provider_bias + 0x101fc** before entering guest code.
- Consumer dynsym #2 is undefined GLOBAL/DEFAULT FUNC `guest_imported_u32`. Both providers use SONAME `libprovider.so` and define the same spelling as dynsym #1, GLOBAL/DEFAULT FUNC at RX ELF VA **0x101fc**, size **8**. Their single `MOVZ W0` immediate differs (42 or 99, two file bytes). They have no DT_NEEDED or relocations.

## Independent oracle

```powershell
python -B fixtures/arm_function_import/verify.py
python -B fixtures/arm_function_import/verify.py --rebuild --unicorn
python -B fixtures/arm_function_import/verify.py --unicorn --json
```

Verified with LLVM/LLD 23.1.3 and Unicorn 2.1.4 on Windows. Linking the consumer against either provider generates identical consumer bytes. The oracle resolves the name from actual dynamic tables, writes the single slot, and maps final R/RX/RW segment permissions. It enters unchanged guest code, with an aligned guest stack and an unrelated initial X0. Both providers return their own value at both placement orders after **12 instructions** along the normal caller → PLT → provider → caller route. SP is aligned at the provider, X30 points at the caller's instruction after BL, X19 is unchanged, and SP and the outer return address are restored.

The four unbound controls leave the raw initial slot intact. They branch to unmapped VA 0x10270 after seven instructions and do not execute provider code. This verifies the need for the eager write; it does not simulate a lazy resolver. `oracle.json` holds all eight traces, and `llvm-*.txt` records independent disassembly and metadata. This tests fixture semantics, not the Rust linker or whole-app compatibility.
