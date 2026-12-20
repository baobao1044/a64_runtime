/* Owner-created freestanding single-module static TLS fixture. */
typedef unsigned int u32;
#ifndef TLS_INITIAL
#define TLS_INITIAL 42
#endif

__thread volatile u32 tls_initialized
    __attribute__((aligned(32), tls_model("local-exec"))) = TLS_INITIAL;
__thread volatile u32 tls_uninitialized
    __attribute__((aligned(16), tls_model("local-exec")));

u32 read_tls_u32(void) {
    return tls_initialized;
}

u32 read_tls_zero(void) {
    return tls_uninitialized;
}
