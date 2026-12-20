// SPDX-License-Identifier: CC0-1.0
// Original test-only fixture. No syscalls, memory accesses, imports or Android ABI use.
.text
.p2align 2
.globl _start
.type _start, %function
_start:
    movz x0, #5
.Lagain:
    sub  x0, x0, #1
    cbnz x0, .Lagain
    add  x0, x0, #42
    ret
.size _start, .-_start