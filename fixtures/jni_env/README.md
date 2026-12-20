# Single-slot JNI GetVersion fixture

`libjnienv.so` is an original, 1,696-byte, little-endian AArch64 ET_DYN. Its sole dynamic export is the 32-byte function `guest_get_jni_version` at ELF VA `0x10234` (file offset `0x234`). Source: `version.S`. No DT_NEEDED, dynamic relocations, initializers or JNI_OnLoad. This is neither a general JNI implementation nor evidence a third-party APK or Android VM ran.

At entry, X0 points to a synthetic guest JNI environment cell, whose single pointer leads to a guest function table. Slot 4 is the 64-bit GetVersion virtual callback address. No OS or actual Android function is called. The entry routine reserves 16 aligned stack bytes, saves caller LR, reads exactly two guest pointers, issues BLR, reloads LR, restores SP and returns. Its callback is intentionally allowed to clobber X11 (AAPCS64 caller-saved).

## Reproduce

From the project root:

```
python fixtures/jni_env/verify.py --rebuild --unicorn
```

Inputs: LLVM tools `llvm-mc`, `ld.lld`, `llvm-readelf` on PATH; Python 3 with `unicorn`. Verified with LLVM/LLD 23.1.3 (WinLibs) and Unicorn 2.1.4 on Windows. The script compares two scratch builds to the shipped bytes and inspects the actual ELF program segments/dynamic symbol before mapping the segments into Unicorn. It does not modify the shipped fixture.

Manual assembly (in this directory, write object/output to a scratch directory):
```
llvm-mc -triple=aarch64-linux-android -filetype=obj version.S -o version.o
ld.lld -m aarch64linux -shared --build-id=none --hash-style=sysv -z noexecstack -soname libjnienv.so version.o -o libjnienv.so
```
SHA-256: `a89d01db8b31b82174600e274ccdc9503d9299b3c6b5c8f24ef7ca5fae095313`. Different linker versions can change layout or metadata, not necessarily semantics.

## Independent oracle

- SP starts at `0x03001000` above an RW guest page. The callback checks its aligned SP, its incoming X0, its LR and the saved caller address at [SP]. It sets W0 to the chosen result, clobbers X11, redirects PC to LR, and executes **no** guest instruction at the virtual callback point.
- Two different image load biases, env/table/callback/return addresses; two returned values (canonical `0x00010006` = 65542 and a distinguishing control `0x10203004`); two instruction budgets. All eight combinations pass.
- Exactly one callback. The four guest data accesses are stack write, env read, table-slot read and stack read, in that order. SP and original LR are restored; there is no dependency on X11. At budget 7 the final RET has not executed; budget 8 reaches the original caller PC. No callbacks count as guest instructions.
