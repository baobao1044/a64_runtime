// Project-owned AArch64 function call fixture. No arguments.
.text
.p2align 2
.global call_imported_u32
.type call_imported_u32,%function
call_imported_u32:
    sub sp, sp, #16
    str x30, [sp, #8]           // Preserve return address, keep SP 16-byte aligned.
    bl guest_imported_u32
    ldr x30, [sp, #8]
    add sp, sp, #16
    ret
.size call_imported_u32, .-call_imported_u32
.section .note.GNU-stack,"",%progbits
