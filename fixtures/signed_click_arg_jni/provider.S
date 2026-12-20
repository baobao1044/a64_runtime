// Project-owned AArch64 leaf: W2 is the Java integer after the two JNI ABI references.
.text
.p2align 2
.global guest_imported_u32
.type guest_imported_u32,%function
guest_imported_u32:
    add w0, w2, #7
    ret
.size guest_imported_u32, .-guest_imported_u32
.section .note.GNU-stack,"",%progbits
