# Owned ARM64 direct Bionic dup

The initial qualification freezes an ordinary Clang AArch64 C caller that
has a real undefined `dup` symbol and `R_AARCH64_JUMP_SLOT` relocation. It
never uses the raw syscall import for duplication. The baseline is exact
public Wave 53 `9f43feb994c67527c2cf25fbdc85be54a8db6956`. The baseline-only
workflow uses no production changes and observes whether linkage returns
`UnresolvedSymbol` for this exact owner and symbol.

The intended fixture uses an owned read-only in-memory file only. It records
independent opens, alias cursor and lifetime, short read and EOF, per-fd
`FD_CLOEXEC`, and the ordinary invalid closed or negative fd behavior.
Candidate execution is a separate phase if the exact linkage gap is
verified.
