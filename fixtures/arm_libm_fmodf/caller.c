/* Owned freestanding AArch64 caller; W0/W1 carry unrelated sentinel bits. */
extern float fmodf(float dividend, float divisor);

unsigned owned_fmod_bits(unsigned unrelated_w0, unsigned unrelated_w1,
                         const volatile float *input) {
    (void)unrelated_w0;
    (void)unrelated_w1;
    const float x = input[0];
    const float y = input[1];
    float result = fmodf(x, y);
    unsigned bits;
    __builtin_memcpy(&bits, &result, sizeof(bits));
    return bits;
}

unsigned owned_fmod_twice_bits(unsigned unrelated_w0, unsigned unrelated_w1,
                               const volatile float *input) {
    (void)unrelated_w0;
    (void)unrelated_w1;
    const float x = input[0];
    const float y = input[1];
    const float first = fmodf(x, y);
    float result = fmodf(first, input[2]);
    unsigned bits;
    __builtin_memcpy(&bits, &result, sizeof(bits));
    return bits;
}
