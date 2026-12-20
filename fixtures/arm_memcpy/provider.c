/*
 * Project-owned freestanding reference, for disjoint mapped guest buffers.
 * Not a runtime system library. Independent Unicorn oracle calls this code;
 * the bounded Rust model may intercept the linked entry instead.
 */
typedef __SIZE_TYPE__ size_t;

void *memcpy(void *restrict dst, const void *restrict src, size_t length) {
    unsigned char *d = dst;
    const unsigned char *s = src;
    for (size_t i = 0; i < length; ++i) {
        d[i] = s[i];
    }
    return dst;
}
