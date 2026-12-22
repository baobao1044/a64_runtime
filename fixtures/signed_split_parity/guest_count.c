/* Owned freestanding AArch64 observer of caller-supplied text bytes. */
typedef unsigned long long Wide;

Wide asset_byte_totals(const volatile unsigned char *base, Wide base_size,
                       const volatile unsigned char *feature, Wide feature_size) {
    Wide a = 0;
    Wide b = 0;
    for (Wide n = 0; n < base_size; ++n) {
        a += base[n];
    }
    for (Wide n = 0; n < feature_size; ++n) {
        b += feature[n];
    }
    return (a << 32) | b;
}
