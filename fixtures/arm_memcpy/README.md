# One owned `memcpy` call through a real AArch64 PLT

These are small project-owned ELF fixtures with ordinary C ABI semantics:

- `libconsumer.so` exports `void *call_owned_memcpy(void *dst, const void *src, size_t count)` at ELF VA **0x10258** (24 bytes). It saves X30 in an aligned 16-byte frame, calls the symbol PLT with `BL`, then restores X30 and SP. It does not assign X0/X1/X2 before the call.
- It has one `DT_NEEDED`: **libowned_memcpy_support.so**. The symbol PLT at **0x10290** executes ADRP X16, LDR X17, ADD X16, BR X17. The sole relocation is `R_AARCH64_JUMP_SLOT` at file/ELF VA 0x240, with `r_offset=0x20378`, `r_info=0x0000000200000402`, and zero explicit addend. Its file-backed GOT slot holds unrelocated PLT0 VA 0x10270 before binding.
- The provider's only dynamic export is global/default `memcpy` at RX ELF VA **0x101fc**, size **32 bytes**. It has no imports or relocations. The implementation is the freestanding C byte loop in `provider.c`, compiled by clang. It returns the original guest destination address. No host C library or ABI handle is loaded.

## Independent executed oracle

```powershell
python -B fixtures/arm_memcpy/verify.py
python -B fixtures/arm_memcpy/verify.py --rebuild --unicorn
python -B fixtures/arm_memcpy/verify.py --unicorn --json
```

The verifier admits only the two pinned binary digests. It reads their actual dynamic tables, eagerly binds the one slot, and then executes the **original LLVM caller and compiled C provider** in Unicorn. It tests 0, 1, 7, 37, 128 and 4096 bytes at two consumer/provider placement orders (12 cases). Inputs are disjoint, intentionally unaligned, wholly contained guest buffers. Source pages are read-only, destination and stack pages are non-executable. Every byte read/write is checked, including unchanged source data and guard bytes outside the copy. A zero-length copy makes no buffer access. X0 returns the destination, and the caller's SP/LR are restored. The real compiled loop retires **6n + 14** guest instructions end to end; this count is not a prediction for a Rust modeled ABI callback.

Two clean builds on Windows with LLVM/clang/LLD 23.1.3 exactly match both checked-in ELFs. Unicorn 2.1.4 is used for the oracle. `oracle.json` has the 12 records; `llvm-*.txt` records disassembly and extracted ELF metadata. The C reference is never run on overlapping, unallocated or host buffers. Such invalid-argument cases belong only in the bounded model's own tests. The intended Rust model may stop at the checked provider entry and use an explicitly bounded guest-memory operation rather than execute this C routine.
