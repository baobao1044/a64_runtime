# Owned ARM64 virtual file descriptions and EOF

Test-only coverage on production Wave 52
`9be2b3df41314f0222e6d5e6b0326e0ab4a265b2`. One owned Clang AArch64 DSO
opens the same seeded read-only in-memory guest file twice. The calls enter
actual Bionic PLT stubs for `open`, `read`, `lseek`, `close`, and the
existing `syscall` import with AArch64 `SYS_DUP=23`. There is no plain libc
`dup` PLT import, no guest SVC instruction and no guest access to host paths.

Read A yields `abc` while an independent open B still yields `ab`. The alias
of A starts at offset 3, reads `de`, and advances A to 5. Seeking A to 6
updates the alias, while B independently reads `cde` and stays at 5. Closing A
leaves the alias able to read a short `ghij`, then get two zero-byte EOFs
without touching its buffers. A fresh open of the same file begins at 0 and
reads `abcd`. Both runs in one bridge must agree, preserve the fixture bytes,
and leave no live descriptors or descriptions. This is the ordinary shared
cursor distinction from [Linux dup(2)](https://man7.org/linux/man-pages/man2/dup.2.html),
not general filesystem or Android-device qualification.

The same compiled ELF is used at baseline and candidate on each host. A
temporary cfg-test-only observer records counters on the pristine public
baseline, and its original files are restored. There are no production
changes. Windows x64 native and Linux x64 interpreter counts are recorded
separately.

Replay with a clean separate baseline checkout, Clang, LLVM objdump, LLD
(or pinned rust-lld), Python and Rust 1.100.1 for the selected host:

```text
python -B fixtures/arm_owned_vfs/probe.py --baseline <wave-52> --triple <host-triple> --out <new-json-file>
```
