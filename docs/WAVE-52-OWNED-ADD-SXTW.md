# Owned ARM64 nonflagging ADD SXTW

Official Clang independently emits `ADD Xd, Xn, Wm, SXTW #3` in both the
owned signed integer address leaf and the normal interior-array access leaf.
The implementation adds only nonflagging X64 ADD with SXTW shift 0–4, beside
the existing UXTW form. It sign-extends the low 32 bits before shifting and
then adds modulo 2^64, without modifying NZCV. Encoding 31 means SP at Rn/Rd
and WZR at Rm. Other register widths, extensions and flagging/subtract modes
still follow their prior unsupported path. See [Arm's ADD extended register
reference](https://support.arm.com/documentation/100076/0100/A64-Instruction-Set-Reference/A64-General-Instructions/ADD--extended-register-?lang=en).

The same ELF is executed on the exact public Wave 50 baseline and the
candidate for each host. Pure integer address tests cover a high-half
register sentinel, signed MIN/MAX and wrap without dereferencing those
results. Real loads and stores use signed indices -2, 0, +2 from element 2 of
an actual five-element guest array. The proof verifies exactly the intended
slot changed and the neighboring slots did not. Separate arithmetic tests
check reserved shifts, other legal but unsupported opcode forms, SP, WZR,
register aliases, immutable NZCV and exact fuel accounting.

The existing separately compiled Wave 50 UXTW and unmodified original
Wave 48 pthread_once callers also execute on the candidate. Existing memory
permissions, sizes, admission and instruction budgets are unchanged.
Windows native entries and Linux reference interpreter steps are recorded
separately. This is not generic signed addressing support, real ARM hardware
execution or Android device qualification.

Replay from a clean candidate checkout with official Clang, LLVM objdump,
LLD and the pinned original LLVM version for the pthread control, Python and
Rust 1.100.1. The baseline must be a separate clean copy of
`5fa4b1687233a15cd5a7839fc38bfdcadf101444`:

```text
git fetch --depth 1 --no-tags origin 08e55e04316b1a9050a02769741eca762995161d
python -B fixtures/arm_add_sxtw/probe.py --baseline <wave-50> --triple <host-triple> --out <new-json-file>
```
