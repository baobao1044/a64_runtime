.text
.global _start
_start:
    movz x1, #0xffff, lsl #48
    movz w1, #3
    movz x2, #7
    str  x2, [sp, #8]
    movz x3, #0xffff, lsl #32
    ldr  w3, [sp, #8]
.Lloop:
    adds w3, w3, #1
    subs w1, w1, #1
    cbnz w1, .Lloop
    str  w3, [sp, #0]
    ldr  x0, [sp, #0]
    ret
