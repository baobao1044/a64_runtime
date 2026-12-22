/* Owned freestanding AArch64 address calculation and ordinary array access. */
typedef unsigned int U32;
typedef unsigned long U64;

U64 owned_uxtw_address(U64 base, U32 index) {
    return base + (U64)index * sizeof(U64);
}

U64 owned_uxtw_replace(volatile U64 *base, U32 index, U64 replacement) {
    volatile U64 *element = base + index;
    /* Expose the computed address as an SSA value, not a fused indexed load.
       The empty barrier emits no guest instructions. */
    __asm__ volatile ("" : "+r"(element));
    U64 before = *element;
    *element = replacement;
    return before;
}
