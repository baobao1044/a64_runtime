# Architecture

`a64_runtime` executes Android APK components on Windows x86-64 using clean-room Rust (`edition = "2024"`, zero external crates) without bundling an AOSP OS image or Google Mobile Services.

## Pipeline Overview

```text
APK / Split Set
  ├─► src/apk.rs + src/deflate.rs + src/apk_v2.rs + src/apk_v3.rs
  │     Bounded ZIP reader (<=256 MiB APK, <=512 MiB split set),
  │     RFC 1951 inflate (<=128 MiB compressed / <=256 MiB inflated),
  │     zipalign padding acceptance, APK Signature Scheme v2/v3 verification
  │
  ├─► src/manifest.rs + src/arsc_label.rs + src/axml_layout.rs
  │     Binary AndroidManifest.xml (<activity-alias>, launcher activities),
  │     resources.arsc (131,072 strings, 65,536 entries, styles, TYPE_REFERENCE depth 8),
  │     binary XML layout inflation (res/*.xml <= 1 MiB)
  │
  ├─► src/dex.rs + src/apk_exec_probe.rs (+ strict profiles dex_vm.rs / portable_dex_vm.rs)
  │     DEX 035–039 parser & multi-DEX bytecode VM:
  │     ALU/wide/arrays/switches/try-catch/lazy <clinit>, Java/AndroidX stdlib subset,
  │     bounded regex Pattern/Matcher, sandboxed File/Settings/Log,
  │     setContentView / findViewById UI tree propagation
  │
  ├─► src/elf_dynlink.rs
  │     ELF64 ET_DYN EM_AARCH64 loader: PT_LOAD (W^X), PT_GNU_RELRO,
  │     DT_NEEDED, DT_ANDROID_RELA (APS2 SLEB128), DT_RELA/JMPREL,
  │     DT_VERDEF / DT_VERDEFNUM / DT_VERNEED / DT_VERNEEDNUM / DT_VERSYM,
  │     DT_INIT_ARRAY / DT_FINI_ARRAY / audit_dso()
  │
  ├─► src/bionic_jni_bridge.rs
  │     614 resolved Bionic/NDK/EGL/GLES/MediaNDK/AImage/libc/libm/pthread imports,
  │     492 TrapId stubs inside an 8 KiB TRAP_PAGE (1,024-slot capacity),
  │     sandboxed in-memory VFS, cooperative single-thread pthread model,
  │     bidirectional JavaVM / JNIEnv dispatch, lazy GuestGlesContext attachment
  │
  ├─► src/guest_dbt.rs + src/guest_mem.rs + src/guest_block.rs
  │     AArch64 -> Win64 x86-64 dynamic binary translator:
  │     W^X 64 KiB RxArena slabs (VirtualProtect + FlushInstructionCache),
  │     intra-slab block chaining, 256 MiB GuestMemory software TLB,
  │     scalar FP32/FP64, 128-bit NEON SIMD, ARMv8.3/8.5 HINT-space NOPs,
  │     DbtEngine::run_with_traps() for BRK and Bionic/EGL/GLES trap stubs
  │
  └─► src/guest_gles_bridge.rs + src/main.rs (apk-run-ui)
        GLES 3.0 software rasterizer + live Intel UHD 620 ANGLE D3D11 parity,
        opt-in visible Win32 HWND + a64_wnd_proc + PeekMessageW InputEventQueue pump,
        handle_window_resize, 2D UI boxes & 5x7 ASCII bitmap font,
        pure-Rust BMP/PPM framebuffer capture
```

## Memory & W^X Safety

- **JIT arena (`RxArena`):** Allocates 64 KiB slabs writable during emission, then transitions to execute-only/RX via `VirtualProtect` + `FlushInstructionCache`. Errors in `DbtEngine::patch_links` / `compile_block` fail closed by clearing the cache.
- **Guest address space (`GuestMemory`):** `MAX_MAPPED_BYTES = 256 MiB`, preserving ELF `PT_LOAD` W^X permissions and sealing `PT_GNU_RELRO` to `Perms::READ`.
- **Trap page (`BionicJniBridge`):** `TRAP_PAGE_LEN = 8192` bytes (`1,024` stubs at `8` bytes/slot; `492` used in Wave 17). Read-only NDK constants live on a separate `4 KiB` page (`NDK_CONST_ADDR = 0x2000_3000`, marked `Perms::READ_WRITE` in Wave 16 for writable POSIX globals such as `optind`, `optarg`, `daylight`, `timezone`).
- **Host graphics safety:** Krita's bundled ANGLE 2.1.0 (`EGL 1.5` / `GLES 3.0` on D3D11) crashes on concurrent multi-thread `EGLContext` teardown. `AngleBackend` enforces a single active instance per process with a display refcount, and tests serialize under `ANGLE_TEST_LOCK`.

## Strict Backward-Compatible Profiles

Earlier bounded single-profile modules (`src/dex_decode.rs`, `src/dex_vm.rs`, `src/dex_scalar_cfg.rs`, `src/portable_dex_vm.rs`, `src/guest_machine.rs`) remain unchanged so their negative-control error contracts continue to pass independently of general multi-DEX/DBT scaling.

## Security & Integrity Boundaries

1. **Zero native execution of guest binaries:** Third-party APKs and `.so` libraries are parsed and executed strictly inside the Rust DEX VM, `GuestMemory`, in-memory VFS, and `DbtEngine`.
2. **No host filesystem / network leakage:** Guest `openat`/`stat`/`File`/`FileInputStream` operate on the sandboxed in-memory VFS. Network syscalls fail closed (`-1` / `ENOSYS`).
3. **No anti-cheat / attestation bypass or spoofing:** `Settings$Secure.getString("android_id")` returns `null`; `__system_property_get` returns empty `0`. Pure setup JNI stubs used in probing are explicitly labeled `[native-stub]`.
4. **No external crates:** Only Rust `std` and explicit Win32 FFI (`kernel32`, `user32`, `ws2_32`, dynamic ANGLE DLL loading).
