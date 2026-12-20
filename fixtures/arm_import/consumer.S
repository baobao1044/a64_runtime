// Owner's test fixture: read a linker-filled GOT entry passed in X0.
.text
.p2align 2
.global read_imported_u32
.type read_imported_u32,%function
read_imported_u32:
    ldr x1,[x0]
    ldr w0,[x1]
    ret
.size read_imported_u32, .-read_imported_u32

// This routine is not called by the baseline test. Its genuine GOT references
// cause LLD to generate a data import rather than a synthetic dynamic record.
.local got_anchor
.type got_anchor,%function
got_anchor:
    adrp x9,:got:guest_imported_u32
    ldr x9,[x9,:got_lo12:guest_imported_u32]
    ret
.size got_anchor, .-got_anchor
.section .note.GNU-stack,"",%progbits
