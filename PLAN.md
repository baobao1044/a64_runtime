# APK Runtime — implementation plan (Windows x86-64)
2026-12-18. Supersedes DESIGN.md for product architecture. Android Emulator/AOSP system images are not shipped. Public specifications and controlled reference tools may be used in development. No Google services, no bundled stock Android OS image, no binary translation engine embedded as a replacement for our own.

## Contract
- Rust on Windows x86-64, initially Intel i5-8250U / 11.9 GiB RAM. AArch64 guest code -> x86-64. Start with arm64 only; armv7 and x86 native Android .so support are later decisions. Keep unsupported operations explicit.
- No stealth or bypass of anti-cheat, emulator restrictions, app attestation or DRM. Test only code/apps we own or are allowed to run. Apps that explicitly reject virtual runtimes or need Google services can remain unsupported. An authorized, unmodified physical phone is an optional distinct backend, subject to app rules.
- A translator executes native instructions; it does not implement an Android runtime. An APK launch without a stock image requires enough DEX/Android APIs and, for JNI apps, a compatible native environment. Scope is incremental, not general APK compatibility at v1. Rendering/FPS come later.

## 0 — Specifications and test oracle
Create a Rust workspace with arm64-decode, reference interpreter, typed IR, x64 backend and tests. Pin toolchain. Use public Arm ISA + AAPCS64; use hand-checked instruction vectors and a pinned independent oracle (e.g. QEMU in development only) on owned fixtures. Compare GPRs, NZCV, PC, guest memory and fault behavior, not just an exit value. Keep a failing regression corpus.

## 1 — AArch64 execution and our DBT
1A: integer ALU, W/X width semantics, SP vs zero register, flags and control flow. Minimal bounded guest memory with permissions, loads/stores and explicit faults. Get a small integer loop passing against reference and oracle first.
1B: lower decoded blocks to IR and hand-emit x86-64; enforce writable-or-executable code pages, respect Win64 host ABI and reserve host state. Cache translated blocks with guest code-page identity and invalidation; terminate budgeted guest work safely. Validate interpreter/JIT/oracle agreement, then profile warm runtime, cold translation time, code size and memory. Add SIMD/FP, atomics and thread semantics only as needed for the next milestone. Do not promise a speedup based on a tiny test.

## 2 — Native Android compatibility slice
Guest ELF64 loader for owned fixtures, relocations, stack/TLS and the guest dynamic linker/syscall/Bionic surface actually needed. Use a guest/host permission boundary and deny unsupported host access by default. Gate: run a small ARM64 position independent library, then JNI call in both directions with known results; no APK claim yet. Do not load Android .so into Windows as a native DLL.

## 3 — One APK without an Android image
Write a deliberately small DEX interpreter/runtime and Android high-level compatibility layer: manifest/resources, class loading, package/lifecycle, minimal service and UI stubs as required by a first-party fixture, and JNI glue to Milestone 2. Start with a platform-API-only, no-GMS sample: install, launch, run a timer, persist and reload data, verify an observable heartbeat. Then try one small JNI APK. Log required and missing APIs; unsupported behavior fails clearly. Do not label a splash screen or a running process as success.

## 4 — Stability and performance, then graphics
Per-app isolation and resource budgets. Test 1/2/4 sessions against a reference on the same host with matched workloads. Record RSS/commit, idle and active CPU, useful app progress, startup, and recovery during the soak test. Profile actual bottlenecks and introduce block linking/register allocation only when data justifies it; add compositor and GLES/Vulkan coverage as a separate later milestone. Define phone profile or real device needs from target apps. No game compatibility or throughput claims until measured.

## Primary references
- https://developer.arm.com/Architectures/A-Profile%20Architecture
- https://github.com/ARM-software/abi-aa
- https://source.android.com/docs/core/architecture
- https://source.android.com/docs/core/runtime
- https://developer.android.com/google/play/integrity/verdicts

