.text
.global _start
_start:
    add  sp, sp, #16
    sub  sp, sp, #8
    movz w4, #0x8000, lsl #16
    subs w5, w4, #1
    cbz  w5, .Lsum
    movz x8, #7
.Lsum:
    adds w6, w5, #1
    str  w6, [sp, #0]
    ldr  w7, [sp, #0]
    sub  sp, sp, #8
    ret
