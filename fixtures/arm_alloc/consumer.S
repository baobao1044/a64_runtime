// Owned ARM64 gate, no inputs. Control flow is tested only for success.
.text
.p2align 2
.global call_owned_alloc
.type call_owned_alloc,%function
call_owned_alloc:
    sub sp, sp, #16
    str x30, [sp, #8]
    movz x0, #16
    bl malloc
    movz w9, #42
    str w9, [x0]
    ldr w9, [x0]
    str w9, [sp]
    movz w9, #0               // Do not let the result ride a caller-saved register.
    bl free
    ldr w0, [sp]
    ldr x30, [sp, #8]
    add sp, sp, #16
    ret
.size call_owned_alloc, .-call_owned_alloc
.section .note.GNU-stack,"",%progbits
