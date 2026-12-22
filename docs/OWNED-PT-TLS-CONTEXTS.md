# Owned AArch64 PT_TLS context switch proof

Wave 21 adds a test-only submodule to the Wave 16 local-exec implementation.
The bit-identical original LLVM-linked [ELF pair](../fixtures/arm_pt_tls/README.md)
supplies real `PT_TLS` (four initialized bytes, 20 total, alignment 32), real
local-exec relocations consumed by the linker, and real AArch64 TLS readers.
One guest memory and one DBT engine hold separate A/B blocks at full-width
guest TPs. Both begin with the original initializer at TP+32 and BSS zero
at TP+48. The owned [writer](../fixtures/arm_tls_contexts/update.S) executes
ordinary AArch64 `MRS`, loads, and adds, yields at its test-only `BRK` before
either store, and is resumed by the test past exactly that BRK. No host TLS,
system call, guest TP write, arbitrary trap handling, or Android is involved.

Independent arithmetic oracle for each original initializer `N` (42 or 99):

| Checkpoint | A (.tdata, .tbss) | B (.tdata, .tbss) |
|---|---|---|
| Both started, including after the two yields | N, 0 | N, 0 |
| B resumes first | N, 0 | N+9, 202 |
| A resumes with its saved CPU context | N+5, 101 | N+9, 202 |

All observed data values go through the exact existing ELF reader
instructions. A third new block must read N, 0 while the original template
remains unchanged. Each five-instruction reader must not return with only four
instructions of fuel. A and B remain distinct across the pause/resume: the
test checks A's saved CPU state was unchanged by B and both returns restore
their caller PC and keep their own TP.

On Windows x64 the test requires native entries and zero interpreter steps
for the writer (20 instructions) and readers (90 instructions) **per ELF**.
On Linux x64 it requires zero native entries and all 110 steps in the
portable interpreter. The final four-fuel rejection is a separate check
and not counted as native evidence. A preinstalled cross assembler, if
available, independently checks all ten exact writer words.

This is manually interleaved **guest CPU** execution, not host-thread
concurrency, an Android test, or a scheduler. The separate existing pthread
test executes a real AArch64 child, but Wave 16 runs it synchronously,
restores logical parent TID, and has no independent ELF TLS block per
created pthread. No guest pthread TLS isolation is claimed or implemented.

Replay (substitute `x86_64-pc-windows-msvc` on Windows x64):

    python -B fixtures/arm_tls_contexts/probe.py --triple x86_64-unknown-linux-gnu --out /new/path/observations.json
