# First-party AArch64 JNI control library

`libnativefixture.so` is a project-authored ARM64 ELF shared object for testing a **single static JNI leaf**. It exports `Java_com_example_nativefixture_Smoke_nativeAnswer`, corresponding to `static native int nativeAnswer(int value)` / `(I)I`. The AArch64 JNI caller places `JNIEnv*` in X0, the class handle in X1 and its `jint` argument in W2. The leaf ignores the first two parameters; the W0 result is the low 32 bits of `value + 5`. The compiler/linker produce a real ELF; this is not an array of pretend opcode bytes.

## Build and check

From this directory, using LLVM tools on PATH:

```text
llvm-mc -triple=aarch64-linux-android -filetype=obj smoke.S -o smoke.o
ld.lld -m aarch64linux -shared --build-id=none --hash-style=sysv -z noexecstack -soname libnativefixture.so smoke.o -o libnativefixture.so
llvm-readelf -h -l -d -r --dyn-syms libnativefixture.so
llvm-objdump -d libnativefixture.so
python verify.py --rebuild --unicorn
```

`verify.py` does not rewrite the fixture. Its default checks the shipped hash and ELF structure with `llvm-readelf`. `--rebuild` compares independently built output from two distinct temporary directories to each other and to the checked-in bytes. `--unicorn` independently loads the actual PT_LOAD contents, sets segment permissions and a caller return address, invokes the exported function at two nonzero load biases and checks the return PC, register, instruction trace and absence of guest data-memory accesses.

Verified on Windows using WinLibs LLVM/LLD 23.1.3 and Unicorn 2.1.4. Shipped file: **1,728 bytes**, SHA-256 `a6ff1d09c6960763e3f781105cc91fc6f0ec73e6a0277bc143d33f4cb24e4104`. Different linker versions can change non-code metadata, offsets or size; the pinned digest applies to this checked-in fixture. No C runtime, NDK sysroot, Android image or Google services are needed to build it.

## Ground truth

- ELF64, little-endian, EM_AARCH64, ET_DYN, ELF entry point zero (call the exported symbol, not e_entry). SONAME `libnativefixture.so`.
- `.dynsym` has the required null entry and one defined GLOBAL DEFAULT FUNC export of size 8 at RVA `0x10258`, backed by file range `[0x258, 0x260)`. No imported symbol, DT_NEEDED, or relocations. The file has R, RX and RW PT_LOADs and a non-executable GNU stack.
- Instructions: `add w0, w2, #5` (`40 14 00 11`), then `ret` (`c0 03 5f d6`). No syscalls, stack, data reads or writes, `JNI_OnLoad`, dynamic registration or Java callbacks.
- Oracle: 37 → 42, 1 → 6, `0x7fffffff` → `0x80000004`, `0xfffffffb` → 0, `0xffffffff` → 4, `0xfedcba9800000025` in X2 → 42. All six return to the actual link register in exactly two instructions at **both** load addresses (`0x400000` and `0x900000`).

This artifact is a test of strict symbol lookup, load bias, register placement and return behavior. By itself it does not demonstrate a DEX-to-native call, a general JNI environment, Android framework support or running a commercial application.
