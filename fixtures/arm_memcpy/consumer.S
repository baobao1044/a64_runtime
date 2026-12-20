// Project-owned fixture: C ABI call through one real LLVM/LLD JUMP_SLOT.
// void *call_owned_memcpy(void *dst, const void *src, size_t count);
.text
.p2align 2
.global call_owned_memcpy
.type call_owned_memcpy,%function
call_owned_memcpy:
    sub sp, sp, #16
    str x30, [sp, #8]
    bl memcpy
    ldr x30, [sp, #8]
    add sp, sp, #16
    ret
.size call_owned_memcpy, .-call_owned_memcpy
.section .note.GNU-stack,"",%progbits
