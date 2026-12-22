# Original owned pthread_once compiler fixture replay

This is a test-only follow-up to Wave 50. The replay source is the **identical
Git blob** `659fe887bb04491d71e6ea6e9f6457740b256aaf` from
`08e55e04316b1a9050a02769741eca762995161d`, with the original unsigned 32-bit
row and loop indices. It deliberately does not use Wave 48's later LP64 test
workaround. The Windows and Linux jobs require the original official LLVM
20.1.8 and 18.1.3 toolchains, respectively. Each host compiles the canonical
source bytes once with the original recipe, inspects the true AArch64 pthread
PLT calls and historical address instruction, and hashes the ELF before and
after both runtime runs.

The baseline runs exact Wave 49 `6521c2195c1272b52896a8e3f7d2b05f69d07aff`;
the candidate runs exact Wave 50 `5fa4b1687233a15cd5a7839fc38bfdcadf101444`.
Both contain the same Rust observer. The baseline must actually reproduce
the unsupported `0x8b294d14` at guest PC `0x10010904`, not merely return a
nonzero exit. Candidate success requires the actual original guest to
complete the once tokens, sibling and nested calls, recursion/null controls,
bounded failure and retry assertions. The saved observation distinguishes
the expected baseline failure from a candidate failure or a new decode stop.

The separate owned Clang key TSD control does not imply that the original
once fixture exercised TSD. These are synchronous logical guest pthreads,
not host parallelism, POSIX cancellation or Android-device coverage. Backend
counters describe the successful story, not a partial failed baseline.

Replay with Rust 1.100.1 and the matching official LLVM, from this clean
driver checkout and separately clean baseline/candidate runtimes. Fetch the
historical source commit into the driver repository if initially shallow:

```text
git fetch --depth 1 --no-tags origin 08e55e04316b1a9050a02769741eca762995161d
python -B fixtures/arm_pthread_once_original/replay.py --before <wave-49> --after <wave-50> --triple <host-triple> --out <new-json-file>
```
