// First-party JNI GetVersion ABI probe. X0 points to a guest JNIEnv pointer cell.
// Keep SP 16-byte aligned and preserve caller LR on the RW guest stack.
.text
.p2align 2
.global guest_get_jni_version
.type guest_get_jni_version, %function
guest_get_jni_version:
    sub sp, sp, #16
    str x30, [sp]
    ldr x9, [x0]
    ldr x10, [x9, #32]
    blr x10
    ldr x30, [sp]
    add sp, sp, #16
    ret
.size guest_get_jni_version, .-guest_get_jni_version
.section .note.GNU-stack,"",%progbits
