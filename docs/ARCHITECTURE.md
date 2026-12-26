# Architecture

`a64_runtime` executes Android APK components on Windows x86-64 using clean-room Rust (`edition = "2024"`, zero external crates) without bundling an AOSP OS image or Google Mobile Services.

## Pipeline Overview

```text
APK / Split Set
  ├─► src/apk.rs + src/deflate.rs + src/apk_v2.rs + src/apk_v3.rs
  │     Bounded ZIP reader (<=512 MiB APK, <=512 MiB split set),
  │     RFC 1951 inflate (<=128 MiB compressed / <=256 MiB inflated),
  │     zipalign padding acceptance, APK Signature Scheme v2/v3 verification
  │
  ├─► src/manifest.rs + src/arsc_label.rs + src/axml_layout.rs
  │     Binary AndroidManifest.xml (<activity-alias>, launcher activities),
  │     resources.arsc (131,072 strings, 65,536 entries, styles, TYPE_REFERENCE depth 8),
  │     binary XML layout inflation (<include>, <merge>, ViewStub, android:hint, res/*.xml <= 1 MiB)
  │
  ├─► src/dex.rs + src/apk_exec_probe.rs (+ strict profiles dex_vm.rs / portable_dex_vm.rs)
  │     DEX 035–039 parser & multi-DEX bytecode VM:
  │     Application.onCreate -> Activity.onCreate -> onStart -> onResume,
  │     live ApkUiController click / WM_CHAR typing / TextWatcher / OnEditorActionListener,
  │     System.loadLibrary -> BionicJniBridge DT_INIT_ARRAY + JNI_OnLoad + RegisterNatives / Java_*,
  │     re-entrant JniHostCallbacks live HeapObj/statics/array/method/constructor/exception sync
  │
  ├─► src/elf_dynlink.rs
  │     ELF64 ET_DYN EM_AARCH64 loader: PT_LOAD (W^X), PT_GNU_RELRO,
  │     DT_NEEDED, DT_ANDROID_RELA (APS2 SLEB128), DT_RELR, DT_RELA/JMPREL,
  │     R_AARCH64_IRELATIVE IFUNC + R_AARCH64_TLSDESC,
  │     DT_VERDEF / DT_VERDEFNUM / DT_VERNEED / DT_VERNEEDNUM / DT_VERSYM,
  │     DT_INIT_ARRAY / DT_FINI_ARRAY / audit_dso()
  │
  ├─► src/bionic_jni_bridge.rs
  │     904 resolved Bionic/NDK/EGL/GLES/MediaNDK/AImage/libc/libm/pthread imports,
  │     617 TrapId stubs inside an 8 KiB TRAP_PAGE (1,024-slot capacity),
  │     guest JavaVM* (JNIInvokeInterface) + JNIEnv* (JNINativeInterface slots 4..=232),
  │     re-entrant JniHostCallbacks (Varargs / AArch64 __va_list / jvalue*, S0/D0 FP ABI),
  │     Bionic LP64 __sF stdio stride, AArch64 __va_list vsnprintf, opt-in AAPCS64 libm,
  │     sandboxed in-memory VFS, cooperative single-thread pthread model, lazy GuestGlesContext
  │
  ├─► src/guest_dbt.rs + src/guest_mem.rs + src/guest_block.rs
  │     AArch64 -> Win64 x86-64 dynamic binary translator:
  │     W^X 64 KiB RxArena slabs (VirtualProtect + FlushInstructionCache),
  │     intra-slab block chaining, 512 MiB GuestMemory software TLB,
  │     scalar FP16/FP32/FP64, 128-bit NEON SIMD (LD1..4/LD1R..4R/ST1..4 structure, lane & replicate, FCVTN/FCVTL),
  │     EL0 counter/cache MRS, ARMv8.3/8.5 HINT NOPs,
  │     DbtEngine::run_with_traps() for BRK and Bionic/EGL/GLES trap stubs
  │
  └─► src/guest_gles_bridge.rs + src/main.rs (apk-run-ui)
        GLES 3.0 software rasterizer + live Intel UHD 620 ANGLE D3D11 parity,
        visible Win32 HWND + a64_wnd_proc + PeekMessageW InputEventQueue + live ApkUiController,
        EditText hint/focus ring/text caret rendering, handle_window_resize,
        pure-Rust BMP/PPM framebuffer capture
```

## Memory & W^X Safety

- **JIT arena (`RxArena`):** Allocates 64 KiB slabs writable during emission, then transitions to execute-only/RX via `VirtualProtect` + `FlushInstructionCache`. Errors in `DbtEngine::patch_links` / `compile_block` fail closed by clearing the cache.
- **Guest address space (`GuestMemory`):** `MAX_MAPPED_BYTES = 512 MiB`, preserving ELF `PT_LOAD` W^X permissions and sealing `PT_GNU_RELRO` to `Perms::READ`.
- **Trap page & JNI tables (`BionicJniBridge`):** `TRAP_PAGE_LEN = 8192` bytes (`1,024` stubs at `8` bytes/slot; `617` used in Wave 22). `JNI_TABLE_ADDR` (`0x2000_1000`) and `JAVA_VM_TABLE_ADDR` (`0x2000_5000`) are mapped `Perms::READ`, while `JNI_ENV_ADDR` (`0x2000_0000`) and `JAVA_VM_ADDR` (`0x2000_4000`) hold writable `JNIEnv*` / `JavaVM*` table pointers. NDK/POSIX globals live at `NDK_CONST_ADDR = 0x2000_3000`.
- **Host graphics safety:** Krita's bundled ANGLE 2.1.0 (`EGL 1.5` / `GLES 3.0` on D3D11) crashes on concurrent multi-thread `EGLContext` teardown. `AngleBackend` enforces a single active instance per process with a display refcount, and tests serialize under `ANGLE_TEST_LOCK`.

## Strict Backward-Compatible Profiles

Earlier bounded single-profile modules (`src/dex_decode.rs`, `src/dex_vm.rs`, `src/dex_scalar_cfg.rs`, `src/portable_dex_vm.rs`, `src/guest_machine.rs`) remain unchanged so their negative-control error contracts continue to pass independently of general multi-DEX/DBT scaling.

## Security & Integrity Boundaries

1. **Zero native execution of guest binaries:** Third-party APKs and `.so` libraries are parsed and executed strictly inside the Rust DEX VM, `GuestMemory`, in-memory VFS, and `DbtEngine`.
2. **No host filesystem / network leakage:** Guest `openat`/`stat`/`File`/`FileInputStream` operate on the sandboxed in-memory VFS. Network syscalls fail closed (`-1` / `ENOSYS`).
3. **No anti-cheat / attestation bypass or spoofing:** `Settings$Secure.getString("android_id")` returns `null`; `__system_property_get` returns empty `0`. Pure setup JNI stubs used in probing are explicitly labeled `[native-stub]`.
4. **No external crates:** Only Rust `std` and explicit Win32 FFI (`kernel32`, `user32`, `ws2_32`, dynamic ANGLE DLL loading).
