// Project-owned code, no platform dependencies.
// uint32_t read_relocated_u32(const uint32_t *const *slot);
.text
.p2align 2
.global read_relocated_u32
.type read_relocated_u32, %function
read_relocated_u32:
    ldr x1, [x0]
    ldr w0, [x1]
    ret
.size read_relocated_u32, .-read_relocated_u32

.section .rodata,"a",%progbits
.p2align 2
.local payload
.type payload, %object
payload:
    .word @PAYLOAD@
.size payload, .-payload

.data
.p2align 3
.global guest_pointer_slot
.type guest_pointer_slot, %object
guest_pointer_slot:
    .xword payload
.size guest_pointer_slot, .-guest_pointer_slot
.section .note.GNU-stack,"",%progbits
