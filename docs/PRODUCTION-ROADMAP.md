# `a64_runtime` Production Engineering Roadmap

**Status:** Active baseline at Phase 7S (`rustc 1.100.0`, `edition = "2024"`, zero external crates)  
**Target Platform:** Windows x86-64 (reference host: Intel i5-8250U / 11.9 GiB RAM / ANGLE D3D11)  
**Cross-References:** [`PLAN.md`](../PLAN.md) · [`TARGET-ROBLOX.md`](../TARGET-ROBLOX.md) · [`docs/OFFICIAL-APP-READINESS.md`](./OFFICIAL-APP-READINESS.md) · [`docs/LOCAL-TARGET-PREFLIGHT.md`](./LOCAL-TARGET-PREFLIGHT.md) · [`docs/OWNED-APK-QUALIFICATION-NEXT.md`](./OWNED-APK-QUALIFICATION-NEXT.md)

---

## 1. Architectural Mandate & Non-Negotiable Constraints

`a64_runtime` aims to execute unmodified, legitimately obtained Android APKs (DEX + AArch64 native `.so` + resources + EGL/GLES3 UI) directly on Windows x86-64 **without** shipping an AOSP/Android Emulator OS image and **without** Google Mobile Services (GMS).

Every stage in this roadmap is bound by the following invariants:

1. **Zero External Crates & Clean-Room Implementation:** `Cargo.toml` (`edition = "2024"`) keeps `[dependencies]` empty. Core logic uses Rust `std` and explicit Win32 FFI (`kernel32` in `src/guest_block.rs`, `ws2_32` in `src/loopback_os.rs`, and later Win32 threading/window/ANGLE FFI) only. No open-source core logic is copied, and no pre-built binary translation engine or emulator is embedded.
2. **No Bundled OS Image or GMS:** Android framework classes, Bionic libc symbols, Linux AArch64 `SVC #0` syscalls, Binder IPC, and EGL/GLES3 thunks are implemented incrementally and bounded in `a64_runtime`. Unsupported APIs, packages, services, or syscalls fail closed with explicit diagnostics.
3. **Strict Trust, Integrity & Anti-Cheat Boundaries:**
   - **Never** bypass anti-cheat, Play Integrity / Android Remote Attestation, DRM, licensing checks, or emulator/virtual-environment restrictions.
   - **Never** spoof hardware/device identity, patch application binaries, or forge attestation verdicts.
   - When an official application refuses execution due to integrity, attestation, or missing GMS/device trust, record the exact refusal as an **unsupported hard stop** (`RefusedExecution`) and do not attempt evasion.
4. **Legitimate Packaging & Execution Hygiene:** Test only owned fixtures or legitimately obtained, unmodified APKs/split sets with pinned SHA-256 digests and verified APK v2/v3 signatures. **Never** execute APKs natively on Windows outside `a64_runtime`.
5. **Backward-Compatible Strict Profiles:** Existing bounded single-profile modules (`src/dex_decode.rs`, `src/dex_vm.rs`, `src/dex_scalar_cfg.rs`, `src/portable_dex_vm.rs`, `src/guest_machine.rs`) and their negative-control error contracts remain intact while general execution scales in dedicated modules (`src/apk_exec_probe.rs`, `src/arsc_label.rs`, `src/axml_layout.rs`, `src/guest_dbt.rs`, `src/elf_dynlink.rs`, `src/bionic_jni_bridge.rs`, `src/guest_gles_bridge.rs`).

---

## 2. Dependency Order & Stage Graph

```text
Stage 0: Verified Phase 7S Baseline
   │
   ├──► Stage 1: DEX Bytecode, Resources & Binary XML UI Parity
   │       ├── 1A (R2 Immediate): ALU 0x90..=0xe2, BroadcastReceiver.<init>,
   │       │     resources.arsc >16k/styles/refs, Binary XML layout inflation
   │       └── 1B (Follow-on): Arrays, try/catch, cmp/cast, switch,
   │             Context/Application/Intent/Bundle/SharedPreferences/AndroidX,
   │             multi-Activity navigation
   │
   └──► Stage 2: AArch64 DBT, Multi-DSO ELF64 Linker, Bionic & Bidirectional JNI
           ├── 2A (R3 Immediate): STP/LDP, MUL/MADD/MSUB, LDRH/STRH/LDRSW,
           │     BRK trap exit, multi-DSO elf_dynlink, bounded Bionic/JNI bridge,
           │     offline GuestGlesContext pixel verifier
           └── 2B (Follow-on): UDIV/SDIV, TBZ/TBNZ, ADR, bitfields, FP/NEON,
                 full DT_NEEDED/versym/dlopen, SVC #0 + sandboxed VFS,
                 bidirectional JavaVM/JNIEnv + exception bridge
           │
           ▼
Stage 3: Concurrency, Synchronization & Per-App Isolation (PLAN.md §4)
   │  (Multi-thread GuestCpu + Win32 threads, futex, pthread/clone,
   │   Java monitors, Looper/Handler, multi-process Binder, 1/2/4-session soak)
   ▼
Stage 4: Guest-Owned EGL 1.5 / GLES 3.0+ Display, Surface & Input (TARGET-ROBLOX.md §3)
   │  (Guest libEGL.so/libGLESv2.so -> host ANGLE D3D11, ANativeWindow lifecycle,
   │   Win32 touch/key input -> guest queues, verified hardware pixel readback)
   ▼
Stage 5: Independent Acceptance Gates
   ├── Track A: PLAN.md Milestones 0–4 (Owned Platform & Soak)
   ├── Track B: Chrome / WebView Track (Gates C0 → C1 → C2 → C3)
   └── Track C: Roblox Track (Gates 1 → 2 → 3 → 4; Integrity Refusal = Hard Stop)
```

**Parallelism Rule:** Stage 1A (DEX/resources/AXML) and Stage 2A (DBT/ELF/Bionic/JNI/GLES verifier) are independent until JNI bridges guest DEX execution to guest AArch64 native libraries (Stage 2B / Stage 3). Stage 3 concurrency is a prerequisite for real-world multi-threaded rendering and input loops in Stage 4.

---

## 3. Stage 0 — Verified Baseline (Phase 7S)

Grounded in [`PHASE-7S-RESULTS.md`](../PHASE-7S-RESULTS.md), [`PHASE-7R-RESULTS.md`](../PHASE-7R-RESULTS.md), [`PHASE-7Q-RESULTS.md`](../PHASE-7Q-RESULTS.md), [`docs/OFFICIAL-APP-READINESS.md`](./OFFICIAL-APP-READINESS.md), and [`docs/LOCAL-TARGET-PREFLIGHT.md`](./LOCAL-TARGET-PREFLIGHT.md):

### 3.1 Existing Verified Capabilities
- **Package & Signature Verification:** Bounded ZIP/APK reader (`src/apk.rs`), APK Signature Scheme v2/v3 verification (`src/apk_v2.rs`, `src/apk_v3.rs`), verified multi-split selection (`src/split_set.rs`, `src/verified_splits.rs`), and >16 MiB static APK inspection up to 256 MiB (`tests/large_apk_static.rs`, `scripts/check-runtime-targets.ps1`).
- **DEX & Modeled Android Framework:** Strict single-DEX VM (`src/dex_vm.rs`) and shared multi-DEX portable VM (`src/portable_dex_vm.rs`, `src/portable_dex_link.rs`) supporting owned signed fixtures (`fixtures/portable_android_view/*`, `fixtures/portable_button/*`) with Constructor/Activity/TextView/Button callbacks, host SVG emission, `SharedPreferences` persistence (`src/preferences_vm.rs`), loopback TCP (`src/signed_loopback.rs`, `src/signed_http_guest.rs`), and modeled typed Binder worker IPC (`src/binder_*_vm.rs`).
- **Resource & Manifest Inspection:** Binary `AndroidManifest.xml` parser (`src/manifest.rs`) and `resources.arsc` single-string resolver (`src/arsc_label.rs`) bounded at `MAX_POOL_STRINGS = 16_384`, `MAX_ENTRIES = 16_384`, `MAX_TABLE = 8 MiB`.
- **AArch64 Execution & DBT (`src/guest_dbt.rs`, `src/guest_block.rs`):** Reference interpreter (`src/guest_machine.rs`) and Win64 `DbtEngine` with W^X `RxArena` (64 KiB slabs, `VirtualProtect` + `FlushInstructionCache`, fail-closed cache clearing on patch/seal errors), intra-slab block chaining, RW software TLB, and `a64_runtime elf-dbt` CLI.
  - Phase 7S synthetic microbenchmark (`block_bench.exe`): `warm_cache = 401.6 ns` vs `interpreter = 9214.4 ns` per 64-instruction call; `dbt_loop_warm_chained = 1984.0 ns` vs `dbt_loop_ref = 259470.0 ns` (1,203 guest instructions).
- **Isolated Native & Host Graphics Probes:** Narrow single-DSO ELF64 import/relative/TLS/JNI smoke harnesses (`src/function_import_exec.rs`, `src/tls_exec.rs`, `src/jni_env_smoke.rs`, `src/signed_jni_plt.rs`) and **host-side** ANGLE D3D11 GLES3 pbuffer/window probes (`fixtures/gles3_click_window/*`, `fixtures/gles3_signed_shader/*`) driven by host text/modes rather than guest `libGLESv2.so` calls.

### 3.2 Baseline Real-APK Probe Evidence (2026-12-20)
Read-only probe runs of `target\release\a64_runtime.exe` on two locally cached open-source APKs established the exact starting blockers for Stage 1:

1. **`com.termux_1002.apk`**
   - `apk-resource-label`: **PASS** (`resource_id=0x7f100039`, `label=Termux`).
   - `apk-run-probe`: executes **5 steps** (`Lcom/termux/app/TermuxActivity;-><init>()V` -> `Landroid/app/Activity;-><init>()V` -> `Lcom/termux/app/TermuxActivity$TermuxActivityBroadcastReceiver;-><init>(Lcom/termux/app/TermuxActivity;)V`), then stops at:
     `pc=2 reason=unsupported API Landroid/content/BroadcastReceiver;-><init>()V`.
2. **`F-Droid.apk`**
   - `apk-resource-label`: **FAIL** on `0x7f11004e` with `Error: Resolve { id: 2131820622, cause: Limit("string count") }`. Static inspection of `resources.arsc` (2,294,768 bytes) identified three sequential parser limits in `src/arsc_label.rs`:
     1. Global string pool `stringsCount = 22,382 > MAX_POOL_STRINGS (16_384)`.
     2. Styled string pool (`stylesCount = 1`, `stylesStart = 1_175_128`) rejected unconditionally.
     3. Entry `0x7f11004e` is `TYPE_REFERENCE` (`0x01`) aliasing `0x7f110051` -> `TYPE_STRING` (`"F-Droid"`).
   - `apk-run-probe`: executes **12 steps** across 3 DEX units (`launcher_unit=2`, `Lorg/fdroid/MainActivity;` -> `Landroid/app/Activity;<init>()V` -> `Landroidx/collection/SimpleArrayMap;<init>(IILkotlin/jvm/internal/DefaultConstructorMarker;)V`), then stops at:
     `pc=0 reason=unsupported Dalvik opcode 0xdd` (`and-int/lit8`).

### 3.3 Honest Baseline Gaps
- **Official Chrome Android & Roblox:** **NOT RUN** and **NOT CLAIMED**.
- **Android Reference Device/Emulator:** **NOT RUN** (`docs/ANDROID-REFERENCE-7Q.md`).
- **Guest Graphics & Multi-Threading:** Host SVG / host ANGLE pbuffers do not establish guest EGL/GLES3 ABI compatibility; DBT and DEX VMs are strictly single-threaded.

---

## 4. Stage 1 — DEX Bytecode, Resources & Binary XML UI Parity

**Dependencies:** Stage 0 baseline.  
**Core Principle:** Generalize `src/apk_exec_probe.rs`, `src/arsc_label.rs`, `src/apk.rs`, and `src/axml_layout.rs` without adding package-name or class-name special cases, while keeping strict-profile modules (`dex_vm`, `portable_dex_vm`) regression-free.

### 4.1 Stage 1A — Immediate R2 Deliverables (Current Sprint)

| Priority | Workstream | Technical Scope | Target Modules |
| :--- | :--- | :--- | :--- |
| **P0** | **`resources.arsc` Scale & Fidelity** | Raise `MAX_POOL_STRINGS` to `131_072` and `MAX_ENTRIES` to `65_536`; support `stylesCount > 0` by slicing string UTF-8/UTF-16 payload cleanly before `stylesStart` with offset validation; resolve bounded `TYPE_REFERENCE` (`0x01`) alias chains (`MAX_REF_DEPTH = 8`, cycle rejection, backward-compatible rejection of zero/invalid package-id targets); add `resolve_layout_path(table, id)`. | `src/arsc_label.rs` |
| **P0** | **Dalvik ALU Opcodes `0x90..=0xe2` & Wide Moves/Consts** | Implement 23x (`0x90..=0xaf`: `int`, `long`, `float`, `double`), 12x `/2addr` (`0xb0..=0xcf`), 22s `/lit16` (`0xd0..=0xd7` including reverse-subtract `rsub-int`), 22b `/lit8` (`0xd8..=0xe2` including `rsub-int/lit8`), plus `move-wide` (`0x04..=0x06`) and `const-wide` (`0x16..=0x19`). Enforce checked register-pair bounds, `i32::MIN / -1` wrapping semantics, IEEE-754 float/double `div`/`rem`, and clean `ArithmeticException: divide by zero` traps on integer `div`/`rem`. | `src/apk_exec_probe.rs` |
| **P0** | **`BroadcastReceiver.<init>()V`** | Add `Landroid/content/BroadcastReceiver;-><init>()V` constructor hook so receiver subclasses (e.g. `TermuxActivityBroadcastReceiver`) proceed past `super.<init>()`. | `src/apk_exec_probe.rs` |
| **P1** | **Binary XML Layout Inflation & `setContentView(int)`** | Add bounded `apk::read_res_xml` (`res/*.xml`, `<=1 MiB`) and `src/axml_layout.rs` (`InflatedNode` tree, string pool + resource map + namespace/element/CDATA decoding for `android:id`, `android:text`, `android:orientation`, `android:layout_width`/`layout_height` including `@string/` lookup). Wire `Activity.setContentView(I)V` and `Activity/View.findViewById(I)Landroid/view/View;` plus attached `TextView`/`Button` `setText` propagation into `ProbeReport::ui_tree` and `ui_text`. | `src/apk.rs`, `src/axml_layout.rs`, `src/apk_exec_probe.rs` |

### 4.2 Stage 1B — Prioritized Follow-On Blockers (Ordered by Real-APK Demand)

1. **P1 — Arrays & Array Payloads:** `array-length` (`0x21`), `new-array` (`0x23`), `filled-new-array` / `filled-new-array/range` (`0x24..=0x25`), `fill-array-data` (`0x26`) with payload decoding, and typed `aget*`/`aput*` (`0x44..=0x51`) with bounds-check (`ArrayIndexOutOfBoundsException`) and element-type validation. Required immediately after constructor/ALU initialization in Kotlin/AndroidX collections (`SimpleArrayMap`, `ArrayList`, `StringBuilder`).
2. **P1 — Exception Dispatch (`try/catch` & `throw`):** Parse `code_item.tries` and `encoded_catch_handler_list` in `apk_exec_probe`, implement `throw` (`0x27`) and `move-exception` (`0x0d`), unwind intra-method and cross-frame call stacks up to matching catch type or `Throwable`/`finally`, and surface uncaught guest exceptions with full DEX stack traces.
3. **P1 — Comparisons & Primitive Conversions:** `cmpl-float`, `cmpg-float`, `cmpl-double`, `cmpg-double`, `cmp-long` (`0x2d..=0x31`) and `int-to-long` through `int-to-short` (`0x81..=0x8f`). Required by numeric sizing, hashing, and UI layout arithmetic.
4. **P2 — Switch Dispatch:** `packed-switch` (`0x2b`) and `sparse-switch` (`0x2c`) with bounds-checked payload table verification.
5. **P2 — Core Android & AndroidX Framework Stubs + Multi-Config Resources:**
   - Extend `arsc_label` beyond single-table strings/layouts to configuration-qualified selection (density, locale, SDK version, night mode) and merged base+split resource tables (`TARGET-ROBLOX.md §1`).
   - Implement genuine guest-stateful `Context`/`ContextWrapper`, `Application.onCreate`, `Intent` extras, `Bundle`, `SharedPreferences`, `TypedArray`/`AttributeSet`, `Resources`/`AssetManager`, `Log`, `System`/`SystemProperties` (read-only immutable guest properties, no host spoofing), and core `java.lang`/`java.util`/`kotlin.*` runtime primitives (`StringBuilder`, `Arrays`, `HashMap`, `Objects`).
   - Support explicit same-package `startActivity(Intent)` transitions (`docs/OWNED-APK-QUALIFICATION-NEXT.md`) with authenticated manifest Activity lookup and view-token scoping.
6. **P3 — Full Activity Lifecycle & View Hierarchy Dispatch:** `onStart`, `onResume`, `onPause`, `onStop`, `onDestroy`, `onSaveInstanceState`, menu/dialog callbacks, and multi-widget inflation (`LinearLayout`, `FrameLayout`, `ScrollView`, `EditText`, `RecyclerView` adapter hooks).

### 4.3 Stage 1 Exit Criteria & Measurable Gates
- **Gate 1A (R2 Acceptance):**
  - `cargo test --offline --locked --release` passes with 0 failures and 0 regressions in `portable_android_view` / `portable_button`.
  - `a64_runtime apk-resource-label F-Droid.apk` exits `0` and reports `resource_id=0x7f11004e` and `label=F-Droid`.
  - `a64_runtime apk-run-probe` advances `com.termux_1002.apk` past `BroadcastReceiver.<init>()V` (prior stop: 5 steps) and `F-Droid.apk` past opcode `0xdd` in `SimpleArrayMap.<init>` (prior stop: 12 steps), logging exact `executed_steps` and the next real blocker.
  - Owned synthetic APK integration test (`tests/r2_dex_alu_and_layout.rs`) verifies binary XML `setContentView(int)` inflation, `findViewById(int)`, `@string/...` resolution, SVG emission, all ALU groups `0x90..=0xe2`, and divide-by-zero clean termination.
- **Gate 1B (Stage 1 Production Readiness):**
  - Independent two-screen owned SDK qualification APK (`docs/OWNED-APK-QUALIFICATION-NEXT.md`) installs, launches, navigates between two Activities, mutates state via UI input, and persists across restart.
  - Unmodified `F-Droid.apk` and `com.termux_1002.apk` (and an independent Kotlin/AndroidX fixture) complete `Application.onCreate` + main `Activity.onCreate`/`onResume` + `setContentView` layout inflation to an explicit idle/UI-ready or native-JNI boundary without hitting missing core Dalvik opcodes.

---

## 5. Stage 2 — AArch64 DBT Expansion, Multi-DSO ELF64 Linker, Bionic & Bidirectional JNI

**Dependencies:** Stage 0 baseline (runs in parallel with Stage 1A; converges with Stage 1B for JNI-bearing APKs).

### 5.1 Stage 2A — Immediate R3 Deliverables (Current Sprint)

| Priority | Workstream | Technical Scope | Target Modules |
| :--- | :--- | :--- | :--- |
| **P0** | **DBT ISA Expansion & Trap Exit** | Add decode, `step_dbt`, and Win64 x86-64 lowering for: (1) `STP`/`LDP` (32/64-bit signed-offset, pre-index, post-index) with fault-atomic pair TLB preflight and post-success writeback; (2) `MUL`/`MADD`/`MSUB` (32/64-bit); (3) `LDRH`/`STRH`/`LDRSW` (unsigned scaled immediate with `movsxd` sign-extension on `LDRSW`). Add `DbtEngine::run_with_traps` (`DbtStop::Trap { imm, pc, report }`) for `BRK #imm16` while keeping `DbtEngine::run` and `run_dbt_ref` differential contracts 100% unchanged. | `src/guest_dbt.rs` |
| **P0** | **Multi-DSO ELF64 Dynamic Linker** | Map up to 16 `ET_DYN` DSOs (`PT_LOAD` with distinct 64 KiB load biases, rejecting `W|X` and overlapping pages); translate `DT_*` VAs via `PT_LOAD`; bound `DT_SYMTAB` via `DT_HASH`/`DT_GNU_HASH`; resolve symbols across DSOs + host-trapped Bionic imports; apply `R_AARCH64_RELATIVE`, `ABS64`, `GLOB_DAT`, `JUMP_SLOT` (fail-closed on unknown relocs); map Variant I `PT_TLS` (`TPIDR_EL0`); enforce page-aligned `PT_GNU_RELRO` read-only sealing; expose `DT_INIT_ARRAY` VAs and exports. | `src/elf_dynlink.rs` |
| **P0** | **Bounded Bionic/JNI Trap Bridge in `DbtEngine`** | Construct real guest-memory `JNIEnv` + `JNINativeInterface` table + `TRAP_PAGE` (`[BRK #trap_id; RET]` slots); back bounded Bionic runtime thunks (`malloc`, `free`, `calloc`, `memcpy`, `memset`, `strlen`) and JNI slots (`GetVersion`, `NewStringUTF`, `GetStringUTFChars`, `ReleaseStringUTFChars`) via `GuestArena`; drive real multi-DSO C-ABI execution through `DbtEngine::run_with_traps`. | `src/bionic_jni_bridge.rs` |
| **P1** | **Offline Guest GLES3 State & Readback Verifier** | Provide deterministic `GuestGlesContext` (`1..=512` RGBA8 software surface, GLSL ES 3.00 shader validation from `GuestMemory`, buffer/texture upload, `clear`/`draw_arrays` with `u_color` and nearest-neighbor texture modulation, verified `read_pixels_rgba8` back into `GuestMemory`). Decouples `cargo test --offline` CI verification from Stage 4 hardware ANGLE D3D11 readback. | `src/guest_gles_bridge.rs` |

### 5.2 Stage 2B — Prioritized Follow-On Native & DBT Items

1. **P0 — High-Frequency Scalar AArch64 ISA:** `UDIV`/`SDIV`, `TBZ`/`TBNZ`, `ADR`, bitfields (`UBFM`/`SBFM`/`BFI`/`UBFX`/`SBFX`), `EXTR`, `CLS`/`CLZ`/`RBIT`/`REV*`, `CSINC`/`CSINV`/`CSNEG` variants, and unscaled/register-offset load/store forms (`LDUR`/`STUR`, `LDR [Xn, Xm, LSL #]`) dictated by disassembly profiles of real NDK `.so` libraries.
2. **P1 — FP & NEON (`V0..V31`):** Add 32×128-bit `V` registers + `FPCR`/`FPSR` to `CpuState` and `DbtContext`; lower scalar `FMOV`/`FADD`/`FSUB`/`FMUL`/`FDIV`/`FCMP`/`FCVT*`/`SCVTF`/`FCVTZS` and `LDR`/`STR` (`S`/`D`/`Q`), followed by 128-bit NEON SIMD (`ADD`/`SUB`/`MUL`/`MLA`/`AND`/`ORR`/`EOR`/`DUP`/`EXT`/`TBL`/`LD1`/`ST1`) used by `libc.so` (`memcpy`/`strlen` SIMD loops), Skia/Chromium, and Roblox engines.
3. **P1 — Full Dynamic Linker Semantics:** Recursive `DT_NEEDED` topological load order & `DT_INIT_ARRAY`/`DT_FINI_ARRAY` execution in `DbtEngine`, `DT_SYMTAB` GNU symbol versioning (`DT_VERSYM`/`DT_VERNEED`), `dlopen`/`dlsym`/`dlerror`/`dlclose` + `dl_iterate_phdr`, and `R_AARCH64_TLSDESC` / `TLS_TPREL64` dynamic TLS models.
4. **P1 — Linux AArch64 `SVC #0` ABI & Sandboxed VFS:**
   - Implement `SVC #0` trap dispatch (`X8` syscall number, `X0..X5` args, `-errno` return in `X0`) for bounded memory (`mmap`/`munmap`/`mprotect`/`mremap`, `brk`), time/entropy (`clock_gettime`, `gettimeofday`, `getrandom`), process/thread metadata (`getpid`, `gettid`, `getuid`, `uname`, `prctl` allowlist), and futex/clone (Stage 3).
   - Implement an app-private sandboxed Virtual File System (`openat`, `read`, `write`, `pread64`, `pwrite64`, `close`, `fstat`, `newfstatat`, `lseek`, `fcntl`, `getdents64`, `mkdirat`, `unlinkat`, `readlinkat`) rooted strictly inside per-app data/cache/APK-asset directories, with **default-deny** on host OS paths (`/etc`, `C:\`, host user profiles).
5. **P1 — Bidirectional `JNIEnv` / `JavaVM` Bridge:**
   - Wire `System.loadLibrary(String)` / `System.load(String)` from `apk_exec_probe` into `elf_dynlink` (`lib/<abi>/*.so` extraction from verified base/split APKs) and invoke `JNI_OnLoad(JavaVM*, void*)`.
   - Implement full `JNIEnv` object/class/method/field reflection and call-back (`FindClass`, `GetMethodID`, `Call*Method*`, `GetFieldID`, `Get*Field`/`Set*Field`, `RegisterNatives`, `NewLocalRef`/`NewGlobalRef`/`Delete*Ref`, `Throw`/`ExceptionCheck`/`ExceptionClear`) routing guest `.so` calls back into the DEX VM and marshalling DEX exceptions cleanly back to native code.
6. **P2 — DBT Performance & Code Cache Scaling:** Register-cache allocation for hot loops, cross-slab block chaining / indirect-branch inline caches (`BR`/`BLR`/`RET` return-address predictor stack), self-modifying code / `munmap`/`mprotect` page invalidation hooks, and cold-JIT latency profiling (`PLAN.md §1B`).

### 5.3 Stage 2 Exit Criteria & Measurable Gates
- **Gate 2A (R3 Acceptance):**
  - Every new DBT opcode (`STP`/`LDP`, `MUL`/`MADD`/`MSUB`, `LDRH`/`STRH`/`LDRSW`) matches `run_dbt_ref` bit-for-bit across all fuel budgets `0..=N+1` on `CpuState` (GPRs, SP, PC, NZCV) and `GuestMemory`.
  - `elf_dynlink` + `bionic_jni_bridge` loads two AArch64 `ET_DYN` DSOs with `RELATIVE`, `GLOB_DAT`, `JUMP_SLOT`, and `PT_TLS`, runs a multi-function C-ABI call (`STP`/`LDP` frames + `malloc`/`memcpy` + `JNIEnv` callbacks) inside `DbtEngine::run_with_traps`, and verifies heap cleanup.
  - `guest_gles_bridge` passes positive and negative (unmapped/RO destination, invalid shader, zero-area viewport) pixel-readback tests.
- **Gate 2B (Stage 2 Native/JNI Readiness):**
  - An owned Android NDK APK (`System.loadLibrary` -> `JNI_OnLoad` -> `RegisterNatives` -> two-DSO C++ computation + VFS file read/write + callback into DEX `Activity` method) executes end-to-end under `DbtEngine` with differential validation on core AArch64 kernels.

---

## 6. Stage 3 — Concurrency, Synchronization & Per-App Isolation (`PLAN.md §4`)

**Dependencies:** Stage 1B (framework callbacks/lifecycle) and Stage 2B (`SVC #0`, `JNIEnv`, atomic ISA instructions).

### 6.1 Engineering Deliverables
1. **Multi-Threaded Guest Execution & Synchronized `GuestMemory`:**
   - Decouple per-thread `CpuState` + `DbtContext` + TLS (`TPIDR_EL0`) + guest stack from shared `GuestMemory` and `DbtEngine` translated-code cache (`RxArena`).
   - Protect page tables, `RxArena` slab allocation/chaining, and VFS descriptor tables with fine-grained reader/writer or lock-free read paths—never serializing concurrent guest execution under a single coarse lock.
   - Implement AArch64 exclusive/LSE atomics (`LDXR`/`STXR`/`LDAXR`/`STLXR`, `LDADDAL`/`CASAL`/`SWPAL`, `DMB`/`DSB`/`ISB`) backed by host x86-64 `LOCK` instructions or atomic CAS loops.
2. **Linux `clone` / Bionic `pthread` & `futex`:**
   - Map `clone` (`CLONE_VM | CLONE_THREAD | CLONE_SETTLS | ...`) onto Win32 OS threads (`CreateThread`) with clean thread-exit (`exit` / `CLONE_CHILD_CLEARTID` futex wake) and bounded max-thread quotas per app session.
   - Implement `futex` (`FUTEX_WAIT`, `FUTEX_WAKE`, `FUTEX_WAIT_BITSET`, `FUTEX_REQUEUE`, private/shared) directly on Win32 `WaitOnAddress` / `WakeByAddressSingle` / `WakeByAddressAll`.
   - Provide Bionic `pthread_create`, `pthread_join`, `pthread_detach`, `pthread_mutex_*`, `pthread_cond_*`, `pthread_rwlock_*`, and `pthread_key_*` (either via guest Bionic `.so` executing over `SVC #0` `clone`/`futex` or verified host-trapped thunks).
3. **Android Event Loop & Java Monitors:**
   - Implement Java object monitor locks (`0x1d` `monitor-enter`, `0x1e` `monitor-exit`), `Object.wait`/`notify`/`notifyAll`, `java.lang.Thread`, and Android `Looper`/`MessageQueue`/`Handler`/`HandlerThread` so UI-thread vs worker-thread posting works deterministically.
4. **Per-App Process Isolation & Binder IPC:**
   - Isolate each app package and isolated child process (e.g., Chromium/WebView sandboxed renderer process) in separate Windows processes with restricted permissions, private VFS roots, and bounded memory/CPU quotas.
   - Generalize the typed Binder IPC layer (`src/binder_parcel.rs`, `src/binder_guest_parcel.rs`) to real multi-process Windows named-pipe / shared-memory Binder transactions (`IBinder.transact`, `ServiceConnection`, `Messenger`, `ContentProvider` query/insert/update).
5. **Resource Budgets & Soak Harness:**
   - Build a reproducible soak benchmark running 1, 2, and 4 concurrent app sessions against matched reference workloads (`PLAN.md §4`), capturing peak/steady RSS and commit bytes, idle/active CPU %, cold startup time, useful app progress, and clean recovery on guest crash or budget timeout.

### 6.2 Stage 3 Exit Criteria
- Multi-threaded producer/consumer AArch64 native + DEX stress tests pass 1,000+ iterations without data races, deadlocks, or `RxArena`/memory leaks.
- Isolated renderer-like child process starts under restricted permissions, exchanges Binder/FD IPC with the app process, and terminates cleanly when killed or timed out.
- 1 / 2 / 4-session soak suite produces recorded RSS/commit, CPU, latency, and recovery metrics within bounded budgets on the i5-8250U reference host.

---

## 7. Stage 4 — Guest-Owned EGL 1.5 / GLES 3.0+ Display, Surface & Input (`TARGET-ROBLOX.md §3`)

**Dependencies:** Stage 2B (guest AArch64 `.so` ABI & `JNIEnv`), Stage 3 (threaded render loop & `Looper`/input queue).

### 7.1 Verification Boundary: Software Verifier vs. Hardware Readback
- **Stage 2A Offline Verifier (`src/guest_gles_bridge.rs`):** Exercises guest-memory pointer/shader validation and deterministic RGBA8 clear/draw/readback semantics in software with zero GPU/driver dependency inside `cargo test --offline --locked --release`. It verifies **data-contract and guest-memory plumbing**, **not** hardware GPU rendering.
- **Stage 4 Hardware Pipeline:** Replaces the software raster backend for live runs with Win32 host **ANGLE (D3D11)** while keeping the guest ABI boundary (`libEGL.so` / `libGLESv2.so`) identical. Only hardware `glReadPixels` from guest-submitted shaders, buffers, and textures on a real ANGLE surface satisfies `TARGET-ROBLOX.md §3` ("A host-drawn picture or version string is not evidence").

### 7.2 Engineering Deliverables
1. **Guest-Owned `libEGL.so` & `libGLESv2.so` (`libGLESv3`) ABI Thunks:**
   - Provide ELF64 AArch64 stub libraries (or dynamic-linker intercepted DSOs) exporting standard Khronos EGL 1.5 and OpenGL ES 3.0+ symbols (`eglGetDisplay`, `eglInitialize`, `eglChooseConfig`, `eglCreateWindowSurface`, `eglCreateContext`, `eglMakeCurrent`, `eglSwapBuffers`, `glCreateShader`, `glShaderSource`, `glCompileShader`, `glBufferData`, `glTexImage2D`, `glDrawArrays`/`glDrawElements`, `glReadPixels`, etc.).
   - Marshal all guest pointers, GLSL ES 3.00 sources, vertex arrays, uniforms, and textures directly from `GuestMemory` to host ANGLE D3D11 on the render thread; report standard GL/EGL errors (`GL_INVALID_*`, `EGL_BAD_*`) back to the guest.
2. **`ANativeWindow` & Android Surface Lifecycle:**
   - Implement `android/view/Surface`, `SurfaceHolder`, `TextureView`/`SurfaceTexture`, and NDK `ANativeWindow_fromSurface` / `ANativeWindow_getWidth`/`Height` / `ANativeWindow_lock` / `unlockAndPost` / `release`.
   - Drive real resize (`onSurfaceChanged`), background pause (`onPause` -> `eglMakeCurrent(EGL_NO_SURFACE)` / surface destruction), and foreground resume (`onResume` -> surface recreation) transitions cleanly.
3. **Win32 Windowing & Guest Input Injection:**
   - Route Win32 mouse/touch (`WM_LBUTTONDOWN`/`UP`/`MOVE`, `WM_POINTER*`, wheel), keyboard (`WM_KEYDOWN`/`UP`, `WM_CHAR`), and window lifecycle messages through a bounded host-to-guest input ring buffer into Android `MotionEvent`/`KeyEvent` (DEX) and NDK `AInputQueue` (`NativeActivity` / `GameActivity`).
4. **Hardware Pixel Readback & Frame Oracle Verification:**
   - Implement an automated headless/windowed test harness verifying guest-drawn GLES3 frames via `glReadPixels` against deterministic pixel/glyph oracles on ANGLE D3D11 (extending the `fixtures/gles3_*` pattern from host-driven shaders to 100% guest-driven AArch64 `.so` rendering).

### 7.3 Stage 4 Exit Criteria
- An owned AArch64 NDK + DEX APK compiles GLSL ES 3.00 shaders from `GuestMemory`, uploads textures/VBOs, renders an animated scene, responds to live Win32 pointer/key input, survives 5× window resize + pause/resume cycles without leaked contexts/surfaces, and matches pinned pixel readback digests on ANGLE D3D11.

---

## 8. Stage 5 — Acceptance Gates (`PLAN.md` & `TARGET-ROBLOX.md`)

All target tracks remain **strictly independent**. Passing one track or gate never implies passing another.

### 8.1 Track A — `PLAN.md` Core Runtime Milestones (0–4)

| Milestone | Gate Description | Required Pass Evidence |
| :--- | :--- | :--- |
| **M0** | Specs & Test Oracle | Hand-checked AArch64 vectors + pinned reference differential oracle comparing GPRs, NZCV, PC, `GuestMemory`, and faults. *(Baseline met; expanded per new ISA families in Stage 2.)* |
| **M1** | AArch64 Execution & DBT | W^X `RxArena`, Win64 ABI compliance, block chaining, cache invalidation, exact budget stops, differential equality across Stages 1–2 ISA profiles. *(Stage 0 + Stage 2.)* |
| **M2** | Native Android Compatibility Slice | Multi-DSO ELF64 loader, Variant I TLS, bounded Bionic/`SVC #0` + VFS, bidirectional JNI calls with default-deny host boundary. *(Stage 2.)* |
| **M3** | One Standalone APK (No OS Image) | Owned non-GMS platform APK + owned JNI APK: install/verify, launch, timer/thread, persist/reload state, observable UI/heartbeat, explicit unsupported diagnostics. *(Stage 1B + Stage 2B.)* |
| **M4** | Stability, Soak & Graphics | 1/2/4-session isolation soak (RSS/commit, CPU, startup, recovery) + guest-owned GLES3 surface/input/readback. *(Stage 3 + Stage 4.)* |

### 8.2 Track B — Chrome / Android WebView Independent Track (`TARGET-ROBLOX.md`)

Execute sequentially (`C0 -> C1 -> C2 -> C3`); test networking **only** against an isolated private fixture endpoint:

| Gate | Target | Required Pass Evidence | Explicit Non-Claim |
| :--- | :--- | :--- | :--- |
| **C0** | Platform Probes | Signed app resolves resources; isolated renderer-like child starts under restricted guest permissions and exchanges IPC; JNI/native loading, lifecycle, storage partitions, local private HTTP, and guest GLES3 readback pass. | No Chromium or Chrome executed. |
| **C1** | Chromium Content Shell | Pinned upstream revision & AArch64 ABI runs under normal sandbox (no sandbox-disabling flags), loads private local fixture, verifies JS execution, DOM/input, and guest-rendered frame vs. supported Android reference. | Open-source engine path, not official Chrome. |
| **C2** | Android WebView | Pinned legitimate provider via System WebView Shell or owned APK renders same private fixture with navigation/input/lifecycle (never host Windows browser/WebView). *(Optional diagnostic unless required by C3.)* | WebView coverage only. |
| **C3** | Official Chrome Android | Unchanged legitimately obtained release + complete split set (version, ABI, SHA-256 digests, signing recorded); first frame visible; private test page navigation, JS, scroll/canvas, two tabs, profile isolation, background/resume pass without GMS login/sync or disabled security flags. | Not arbitrary internet browsing or GMS feature parity. |

### 8.3 Track C — Roblox Independent Track (`TARGET-ROBLOX.md`)

Execute sequentially (`Gate 1 -> Gate 2 -> Gate 3 -> Gate 4`). `Android 8.0+` and `GLES 3.0+` are published vendor minimums, not sufficiency proofs.

| Gate | Scope | Required Pass Evidence | Hard-Stop & Policy Rules |
| :--- | :--- | :--- | :--- |
| **Gate 1** | Package Inventory | Legitimately obtained official `com.roblox.client` base + complete split set inspected read-only: pin version, SHA-256 digests, manifest, ABI, native `.so` dependency graph, and resources. | Do not bypass licensing, modify the APK, or redistribute packages. |
| **Gate 2** | Platform Gap Closure | Owned SDK/NDK fixtures close every Gap surfaced in Gate 1: split/ABI selection, DEX/framework APIs, multi-DSO Bionic/ELF/JNI, `pthread`/`futex` threading, and guest GLES 3.0+ readback. | Unsupported APIs fail closed explicitly; no vendor-specific hacks in core. |
| **Gate 3** | Viability & First Frame | Launch unchanged official client (only where explicitly permitted), verify first guest-rendered GLES3 frame, pointer/key input responsiveness, and pause/resume process stability. | Separate from online gameplay; first frame does not prove joining a game. |
| **Gate 4** | Authorized Experience Entry | Under an explicitly allowed environment using an official account with Edit access to its own place, complete legitimate login/launch and entry into that allowed place. | **Integrity / Attestation / Anti-Cheat Refusal = Hard Stop.** Never spoof hardware/device identity, patch checks, forge Play Integrity/Remote Attestation, or retry to evade refusal. |
