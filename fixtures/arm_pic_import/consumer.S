// Project-owned AArch64 PIC fixture. No arguments; return provider's uint32_t.
.text
.p2align 2
.global read_imported_u32
.type read_imported_u32, %function
read_imported_u32:
    adrp x1, :got:guest_imported_u32
    ldr x1, [x1, :got_lo12:guest_imported_u32]
    ldr w0, [x1]
    ret
.size read_imported_u32, .-read_imported_u32
.section .note.GNU-stack,"",%progbits
