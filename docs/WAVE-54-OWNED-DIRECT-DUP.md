# Owned ARM64 direct Bionic dup

The owned Clang AArch64 fixture uses normal direct `dup@plt`, with a real
`R_AARCH64_JUMP_SLOT` relocation and no `syscall` import. On exact public
Wave 53 `9f43feb994c67527c2cf25fbdc85be54a8db6956`, the fixture failed at
linkage with `UnresolvedSymbol` for `dup` from `libowned_direct_dup.so`, on
both hosts. [Baseline proof](https://github.com/baobao1044/a64_runtime/actions/runs/50991236782)

The named wrapper delegates to the same existing `sys_dup` as raw syscall
23. Like named open/read/close, it uses the existing libc errno wrapper.
No VFS or syscall implementation, host access, or trap-page admission
changed. The raw syscall continues to return its modeled raw `-EBADF`;
named libc dup of an ordinary closed or negative fd returns `-1` with
guest errno `EBADF`. New descriptors start with `FD_CLOEXEC` clear and
leave the original descriptor's flag intact. See [Linux dup(2)](https://man7.org/linux/man-pages/man2/dup.2.html).

The final link-and-run test pins the exact per-host ELF hashes recorded by
the initial baseline job. After the named import is available, actual guest
code checks independent opens, shared alias seek/read offsets, surviving
aliases after closing the original, short reads, untouched EOF buffers,
fresh reopen, and no descriptor leaks or mutation of the seeded bytes. It
also reruns the separate original Wave 53 guest using `syscall(23)`. No
operation uses a host file path or executes a host process.

Replay with a clean separate Wave 53 baseline checkout, the same official
Clang/LLD major/minor versions (Windows LLVM 20.1.8, Linux LLVM 18.1.3),
Python, and Rust 1.100.1 for the selected host:

```text
python -B fixtures/arm_owned_dup/probe.py --baseline <wave-53> --triple <host-triple> --expect present --out <new-json-file>
```
