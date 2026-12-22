# Thread-specific data for logical guest pthreads

Bionic's [pthread API](https://android.googlesource.com/platform/bionic/+/master/libc/include/pthread.h)
describes a value for the calling thread, even though the key is shared.
On public Wave 44 `1c0fd87a0bf639eec38c3ccd8b1413e39d389b32`, the
bridge kept one map keyed only by the key number, so a synchronous
child could read its parent's value and leave the parent with the
child's value on return. This is not ELF PT_TLS.

The scoped correction saves the current value map with the suspended
logical pthread, starts each child empty, and drops its values on
return or a guest budget error. It restores the parent and discards
values for any process-wide key a child deleted. Numeric keys remain
monotonic, null removes a value, and the existing 128-key and live
child caps are unchanged. The host helper that explicitly changes
synthetic identity clears the current values; it is not a scheduler.
A non-null destructor now returns `ENOTSUP` without writing a key.
No callback execution, destructor retries, asynchronous scheduling or
new integration with ELF TPIDR_EL0 is implemented.

The owned Clang AArch64 fixture is checked to contain ordinary pthread
PLT calls and no PT_TLS segment. It is built with Clang's
general-register-only option so this integer test does not also require
FP register preservation. It compares exact before/after data
from the same per-host ELF; the older source gets only a temporary
cfg-test observer to measure it. A parent sets one value, sibling and
nested children exercise separate values with new logical TIDs, a late
child deletes a separate shared key, and a replacement key starts
null. The probe checks the existing capacity and deliberately runs an
ordinary bounded child until guest fuel expires, after observing that
it has set a different value. Runtime restoration and resource cleanup
must still hold. No invalid callback is executed.

Run with an independent clean Wave 44 checkout and official Clang,
LLVM objdump and LLD or the pinned Rust toolchain's LLD:
```text
python -B fixtures/arm_pthread_tsd/probe.py --baseline PATH/TO/WAVE44 --triple x86_64-pc-windows-msvc --out proof.json
```
Linux uses `x86_64-unknown-linux-gnu` and measures the portable
interpreter separately. These are logical cooperative guest pthreads,
not OS threads, parallelism, an Android device, or broad POSIX support.
