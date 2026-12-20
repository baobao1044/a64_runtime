// Owner's test fixture: a single exported, immutable integer object.
.text
.p2align 2
.local sentinel
.type sentinel,%function
sentinel:
    ret
.size sentinel, .-sentinel

.section .rodata,"a",%progbits
.p2align 2
.global guest_imported_u32
.type guest_imported_u32,%object
guest_imported_u32:
    .word @PAYLOAD@
.size guest_imported_u32, .-guest_imported_u32
.section .note.GNU-stack,"",%progbits
