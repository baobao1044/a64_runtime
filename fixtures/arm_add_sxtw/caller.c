/* Owned freestanding AArch64 signed address arithmetic and array access. */
typedef int S32;
typedef long S64;
typedef unsigned long U64;

U64 owned_sxtw_address(U64 base, S32 index) {
    /* Multiply as signed 64-bit (all S32 inputs fit), then add unsigned. */
    return base + (U64)((S64)index * (S64)sizeof(U64));
}

U64 owned_sxtw_replace(volatile U64 *interior, S32 index, U64 replacement) {
    volatile U64 *element = interior + index;
    /* Materialize the output pointer separately from the two memory ops. */
    __asm__ volatile ("" : "+r"(element));
    U64 before = *element;
    *element = replacement;
    return before;
}
