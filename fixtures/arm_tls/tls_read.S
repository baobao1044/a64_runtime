// Owned AArch64 architectural TLS read. No stack, imports or syscalls.
.text
.p2align 2
.global read_tls_u32
.type read_tls_u32,%function
read_tls_u32:
    mrs x0, TPIDR_EL0
    ldr w0, [x0]
    ret
.size read_tls_u32, .-read_tls_u32
.section .note.GNU-stack,"",%progbits
