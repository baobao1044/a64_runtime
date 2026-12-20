# ARM64 state oracles

Two hand-written, self-contained little-endian AArch64 programs; no APK, Android runtime, or guest OS. LLVM assembles the source to an object and extracts only its .text. Unicorn provides an independent execution oracle for the Rust runtime. All branches are local and these fixtures require no relocations.

On Windows from the project root:
```powershell
python fixtures/arm_state/verify.py
```

Requires Python 3, Unicorn for Python (verified with 2.1.4), and llvm-mc plus llvm-objcopy on PATH. Default mode reassembles both source files in a temporary directory, runs both programs with full and one-instruction-short budgets, checks manually derived invariants, and compares regenerated binary, JSON and TSV bytes to the checked-in files without changing them. Run with `--write` to refresh after an intentional change, then inspect the differences.

* **Initial state**: little-endian, PC = 0x10000, SP = 0x20000, X30 = 0x30000 (stop sentinel), zero all other X registers and NZCV. A 4 KiB data page starting at SP is zero except for the four initial bytes A1 B2 C3 D4 at SP+4. Code page is read/execute, data page read/write; no guest syscall or host-native code is used.
* **loop_stack**: W writes and W loads clear the upper X half. A three-iteration CBNZ loop increments the loaded value, a W store preserves adjacent nonzero bytes, and the final X load sees both halves. RET is instruction 18. Flags finish at Z+C.
* **flags_stack**: SP adjusts by +16, -8 and -8, returning to its original value. SUBS crosses the signed lower bound with C+V set; ADDS crosses the upper bound with N+V set. A non-taken CBZ leaves X8=7. RET is instruction 11.
* **oracle.json**: initial state, binary SHA-256, final registers, memory and NZCV, execution-order offsets and NZCV before each instruction. `pc_one_short` points to RET.
* **oracle.tsv**: one row per source basename; retired count decimal; pc/sp/nzcv/x0..x30 lowercase hex without prefixes; datahex is the first 16 guest bytes as octets in address order. Suitable for std-only Rust tests.

These are coverage fixtures, not evidence of full ISA or APK compatibility.
