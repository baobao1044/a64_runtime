# Owned ARM64 pthread_once witness

This test-only wave adds an ordinary freestanding owned C caller against the
unchanged synchronous pthread bridge from
`19439ed734c7429c02d15181d5d2e66e69fb1c40`.
Clang and LLD produce a little-endian ARM64 DSO with four pthread PLT imports.
The fixture has no ELF PT_TLS; CI separately runs the existing guest ELF PT_TLS
and Clang TSD controls.

The guest parent initializes token A. A nested guest child initializes token B
before its waiting caller and a later sibling observe both completed values.
Guest `pthread_self` and `pthread_join` verify logical IDs and callback-result
identity. Each initializer runs once and writes a different guest memory
marker. A second arena starts fresh. Same-token recursion returns modeled
`EDEADLK`; null inputs return `EINVAL`.

A different child's initializer writes a guest marker, then exhausts a small
instruction budget during a finite loop. The runtime resets the token to INIT,
returns a bounded error and restores the parent TID and allocation counts.
Prior guest writes remain. The parent calls the same initializer twice with
sufficient budget: the first retry completes; the second does not repeat it.
This test does not assert rollback of other guest state or claim POSIX
cancellation, concurrent waiters, OS scheduling or post-fork behavior.

With official Clang, llvm-objdump, LLD (or pinned rust-lld), Python and Rust
1.100.1 for the host selected in CI, run from a clean checkout of this wave:

```text
python -B fixtures/arm_pthread_once/probe.py --triple <host-triple> --out <new-json-file>
python -B fixtures/arm_pthread_tls/probe.py --triple <host-triple> --out <new-json-file>
```

The Windows x64 and Linux x64 jobs record the guest ELF SHA-256, compiled
call-site counts and native/interpreter counters separately.
