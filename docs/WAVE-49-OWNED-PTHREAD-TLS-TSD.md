# Combined owned ARM64 ELF TLS and pthread key TSD

This test-only wave uses one compiler-built, owned AArch64 DSO on the
unchanged runtime from `2d38165fe0c4d50cf0cb706a3b30e91d05a3f36b`.
Clang emits initialized `.tdata` and zero-filled `.tbss`; LLD emits one
real PT_TLS and standard pthread PLT relocations. The probe independently
checks the compiler's section types and exact TLS sizes/alignment before use.

The freestanding guest obtains its live AArch64 TPIDR_EL0 with Clang's
`__builtin_thread_pointer` and accesses the established single-module
Variant I layout. The fixture checks the 32/48 byte static offsets against
the compiled ELF. It does not provide a replacement resolver or image
patcher, and it does not claim initial-exec dynamic relocations, TLS
descriptors or general dynamic TLS support.

The start, nested start, join and pthread key operations are actual guest
calls. Parent, sibling, nested, aborted and later child snapshots each record
the two thread-local words and pthread key marker together. Fresh guests
start with `[65, 0, null]` even after changes in the parent or a sibling.
Normal return preserves the outer or parent values. A bounded failed child
changes both kinds of state, then exhausts guest instructions; the parent
retains its values and an attempted join of that child returns `ESRCH`. A
new child starts fresh. The probe confirms cached allocation counters and
unmapped child TLS ranges without dereferencing freed guest addresses.

The prior independent real ELF PT_TLS and Clang key TSD controls remain
separate jobs steps. Windows x64 and Linux x64 report native entries and
interpreted instructions for the successful combined story, not an estimate
for the aborted call. This is cooperative logical guest execution, not host
pthread scheduling, concurrent hardware or an Android-device result.

Replay from a clean checkout of the wave with official Clang, LLVM objdump,
LLD (or pinned rust-lld), Python and Rust 1.100.1:

```text
python -B fixtures/arm_pthread_tls_tsd/probe.py --triple <host-triple> --out <new-json-file>
python -B fixtures/arm_pthread_tls/probe.py --triple <host-triple> --out <new-json-file>
```
