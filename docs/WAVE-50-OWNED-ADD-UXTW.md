# Owned ARM64 non-flag-setting ADD UXTW

Trusted LLVM disassembles the original Wave 48 ordinary C fixture's failing
word `0x8b294d14` as `add x20, x8, w9, uxtw #3`. Wave 50 supports only the
64-bit, non-flag-setting ADD extended-register UXTW form in the expanded
reference interpreter and Win64 translator. It reads the low 32 bits of the
second source, zero-extends before shifting left by 0–4, and adds modulo
2^64. NZCV is unchanged; encoding 31 denotes SP at Rn/Rd and WZR at Rm. The
other widths, extensions, ADDS/SUB forms and reserved shifts do not gain
support. See Arm's [ADD (extended register) reference](https://support.arm.com/documentation/100076/0100/A64-Instruction-Set-Reference/A64-General-Instructions/ADD--extended-register-?lang=en).

Clang compiles two normal owned functions: one computes an unsigned integer
address without dereferencing it; the other loads and replaces one 64-bit
element in an in-bounds four-element guest array. LLVM independently verifies
that both linked functions start with the requested UXTW #3 ADD, not an
indexed load or a hand-encoded guest opcode. The same ELF bytes run in
separate exact Wave 49 and candidate checkouts. Tests assert the old decode
stop without memory mutation, then exact numerical results with high-half
register poison, bit 31 set, ordinary width wrap, and preserved neighbors.
Separate exact-word tests cover SP/WZR, register aliases, all legal shifts,
unsupported variants, unchanged flags and a one-instruction fuel resume.

Only the explicitly scoped DBT opcode is added. Guest memory access,
allocation, permissions and bounds checks remain the existing path. A native
entry counter is a Windows x64 translator result, not execution on an ARM64
host or Android device; Linux measures reference interpretation. This does not
qualify a full app or other extended-register instructions.

Replay with the clean Wave 49 baseline checked out at
`6521c2195c1272b52896a8e3f7d2b05f69d07aff`, official Clang, LLVM objdump,
LLD (or pinned rust-lld), Python, and Rust 1.100.1:

```text
python -B fixtures/arm_add_uxtw/probe.py --baseline <clean-wave-49> --triple <host-triple> --out <new-json-file>
```
