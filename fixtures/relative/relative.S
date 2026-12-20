// Project-owned fixture; the text sentinel exists only for image validation.
.text
.p2align 2
.local sentinel
.type sentinel, %function
sentinel:
    ret
.size sentinel, .-sentinel

.section .rodata,"a",%progbits
.p2align 3
.local marker
.type marker, %object
marker:
    .ascii "RelaMark"
.size marker, .-marker

.data
.p2align 3
.global guest_pointer_slot
.type guest_pointer_slot, %object
guest_pointer_slot:
    .xword marker
.size guest_pointer_slot, .-guest_pointer_slot
.section .note.GNU-stack,"",%progbits
