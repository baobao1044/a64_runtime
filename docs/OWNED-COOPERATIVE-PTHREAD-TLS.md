# Owned AArch64 pthread TLS in the synchronous bridge

The existing bridge still executes a guest `pthread_create` routine
synchronously. A linked image admitting one PT_TLS program header now keeps
the original validated initializer independently of mutable main-thread
state. A child receives a page-aligned guest TP and a private zero-filled
RW extent; only the original file-backed TLS bytes are copied. The offset
is the previously validated Variant I local-exec layout (16-byte conceptual
TCB plus any padding). The TCB is otherwise inert; the change does not
implement a dynamic thread vector. Refer to the [Arm AArch64 System V ABI TLS
layout](https://github.com/ARM-software/abi-aa/blob/main/sysvabi64/sysvabi64.rst).

During the existing synchronous start call, both guest TID and
`TPIDR_EL0` select the child. They revert to the caller after the task
returns or errors, including in nested calls. Temporary child TLS and
stack mappings are released at exit, before join. Join preserves the
completed scalar result; it does not keep TLS storage alive. Addresses are
not recycled within the bridge's bounded 16 MiB private guest VA range.
That range is not allocated upfront, and ordinary mapping/arena limits
still apply. TLS allocation exhaustion returns `EAGAIN`, does not publish
an output TID, and frees the staged stack. A fault after the already
published TID preserves the legacy synchronous behavior: no joinable record
is created, and a join reports `ESRCH`. No-PT_TLS, basic join/detach and the
existing validator contracts are unchanged. In-flight nested starts now
count against the existing eight-thread cap.

The owned DSO test executes real AArch64 through the actual guest
`pthread_create`/`pthread_join` bridge. Parent mutates tdata/tbss to
[17,161]; each child independently sees the immutable template [10,0].
Two sibling children write [34,178] and [51,195]. A nested child writes
[85,229]; the outer thread recovers its own [68,212] on return and the
parent is still [17,161]. All four children report different guest
TPs, their own live TID, correct join results, and no temporary mappings
after exit. A separate owned create/read-leaf test measures backend
execution and verifies clean interruption, normal retry, and allocation
exhaustion. Counts from that short leaf are not extrapolated to every
instruction in the longer scenario.

This is **not** a host-thread scheduler, true concurrent guest pthreads,
Android device coverage, DTV/dynamic TLS, or pthread-key TSD isolation.
It enables no new bridge API, arbitrary syscalls, guest TP writes, or
library admission.

Replay (substitute `x86_64-pc-windows-msvc` for Windows x64):

    python -B fixtures/arm_pthread_tls/probe.py --triple x86_64-unknown-linux-gnu --out /new/path/observations.json
