// Owned AArch64 fixture: x0 = checked record array, x1 = positive bounded count.
// Packed record: one modeled trap address, eight GPR arguments, one return slot.
// glClearColor floats are raw bits in the model's GPR convention, not C's FP ABI.
.text
.globl call_owned_batch
.type call_owned_batch,%function
call_owned_batch:
    stp     x29, x30, [sp, #-32]!
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
1:
    ldr     x16, [x19]
    ldp     x0, x1, [x19, #8]
    ldp     x2, x3, [x19, #24]
    ldp     x4, x5, [x19, #40]
    ldp     x6, x7, [x19, #56]
    blr     x16
    str     x0, [x19, #72]
    add     x19, x19, #80
    subs    x20, x20, #1
    b.ne    1b
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    mov     w0, #0
    ret
.size call_owned_batch, .-call_owned_batch
