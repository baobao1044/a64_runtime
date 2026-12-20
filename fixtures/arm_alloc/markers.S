// Owned support library symbols only. A modeled executor must intercept both
// linked entry PCs before fetching/retiring any provider instruction.
.text
.p2align 2
.global malloc
.type malloc,%function
malloc:
    brk #0x711
.size malloc, .-malloc
.global free
.type free,%function
free:
    brk #0x712
.size free, .-free
.section .note.GNU-stack,"",%progbits
