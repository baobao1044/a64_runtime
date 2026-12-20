// Project-owned AArch64 unsigned integer leaf. No imports or system calls.
.text
.p2align 2
.global guest_imported_u32
.type guest_imported_u32,%function
guest_imported_u32:
    movz w0, #@PAYLOAD@
    ret
.size guest_imported_u32, .-guest_imported_u32
.section .note.GNU-stack,"",%progbits
