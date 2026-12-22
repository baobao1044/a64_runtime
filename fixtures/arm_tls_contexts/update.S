// A first-party AArch64 test leaf for the validated arm_pt_tls local-exec layout.
// W0 = .tdata increment; W1 = .tbss increment. No guest syscall or TP write.
.text
.globl tls_add_and_yield
.type tls_add_and_yield, %function
tls_add_and_yield:
    mrs     x8, tpidr_el0
    ldr     w9, [x8, #32]
    ldr     w10, [x8, #48]
    add     w9, w9, w0
    add     w10, w10, w1
    brk     #0x2a           // Owned test runner yields here, before either store.
    str     w9, [x8, #32]
    str     w10, [x8, #48]
    mov     w0, w9
    ret
.size tls_add_and_yield, .-tls_add_and_yield
