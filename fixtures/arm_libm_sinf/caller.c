/* Owned freestanding AArch64 caller. Rust passes an unrelated W0 sentinel. */
extern float sinf(float input);

unsigned owned_sinf_bits(unsigned unrelated_w0, const volatile float *input) {
    (void)unrelated_w0;
    float result = sinf(*input);
    unsigned bits;
    __builtin_memcpy(&bits, &result, sizeof(bits));
    return bits;
}

unsigned owned_sinf_twice_bits(unsigned unrelated_w0, const volatile float *input) {
    (void)unrelated_w0;
    float result = sinf(sinf(*input));
    unsigned bits;
    __builtin_memcpy(&bits, &result, sizeof(bits));
    return bits;
}
