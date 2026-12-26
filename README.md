# `a64_runtime`

Clean-room Rust (`edition = "2024"`, **0 external crates**) runtime experiment for loading, verifying, dynamically translating (AArch64 -> x86-64), and running standalone Android APKs directly on Windows x86-64 — **without** bundling an Android OS image or Google Mobile Services (GMS).

> **Honest Status (Wave 22 verified baseline):** **1,073 / 1,073** release Rust tests passing across 57 suites (`24` ignored owned-toolchain probes, `0` warnings, `0` external dependencies) + **41 / 41** Python `runtime_frontend` tests passing (`2` skipped).
> Full multi-process **Chrome Android** (Blink/V8 renderer + network stack) and full 3D/networked **Roblox** gameplay do **not** run end-to-end yet. Both `org.chromium.chrome.fdroid_819506004.apk` and `Roblox-Silicate-2.750.2046-arm64.apk` complete launcher `Application.onCreate` -> `Activity.onCreate` -> `onStart` -> `onResume` (`stop == None`) in the DEX VM, render interactive Win32 + ANGLE D3D11 UI frames via `apk-run-ui`, and execute their `arm64-v8a` `DT_INIT_ARRAY` constructors + `JNI_OnLoad(JavaVM*, void*)` cleanly inside `DbtEngine`. Third-party test APKs are strictly sandboxed inside `a64_runtime`'s VM/DBT/in-memory VFS and are **never** executed natively on Windows.

**Wave 73 CI evidence.** On hosted Windows and Linux x64, the [Wave 73 run](https://github.com/baobao1044/a64_runtime/actions/runs/51029772911) passed the project's ARM64 math-to-pixel fixture, software GLES regression, and release-mode library tests. A [separate Windows run](https://github.com/baobao1044/a64_runtime/actions/runs/51033938468/job/157564782118) pinned [the same runtime revision](https://github.com/baobao1044/a64_runtime/commit/3b6b24817a955250041a21715e68508b8876d1dc) and verified overlapping Settings sessions and Vietnamese text in hidden Tk widgets. Neither run tested a visible Windows desktop, a personal PC, or an Android device.

---

## Core Capabilities

| Layer | Key Modules | Verified State (Wave 22) |
| :--- | :--- | :--- |
| **APK / ZIP / Signatures** | `src/apk.rs`, `src/deflate.rs`, `src/apk_v2.rs`, `src/apk_v3.rs`, `src/split_set.rs` | Up to **512 MiB** APK (`512 MiB` split set); `inflate_raw` limits **128 MiB** compressed / **256 MiB** inflated; APK v2/v3 verification; zipalign 4 B / 4 KiB / 16 KiB `.so` padding |
| **Manifest & Resources** | `src/manifest.rs`, `src/arsc_label.rs`, `src/axml_layout.rs` | Binary `AndroidManifest.xml` (`<activity-alias>` resolution), `resources.arsc` (`131,072` strings, `65,536` entries, styles, `TYPE_REFERENCE` depth 8, overlayable metadata), binary XML layout inflation (`<include>`, `<merge>`, `ViewStub`, `android:hint`, CESU-8 surrogates) |
| **DEX Bytecode & Framework VM** | `src/dex.rs`, `src/apk_exec_probe.rs`, `src/dex_vm.rs`, `src/portable_dex_vm.rs` | DEX `035`–`039` multi-DEX; `Application.onCreate` -> `Activity.onCreate` -> `onStart` -> `onResume`; live `ApkUiController` click / `WM_CHAR` typing / `TextWatcher` / `OnEditorActionListener`; `System.loadLibrary` -> `BionicJniBridge` (`DT_INIT_ARRAY` + `JNI_OnLoad` + `RegisterNatives` / `Java_*` with live re-entrant `JniHostCallbacks` field/method/constructor/exception sync, primitive/object array & AAPCS64 FP marshaling) |
| **AArch64 -> x86-64 DBT** | `src/guest_dbt.rs`, `src/guest_mem.rs`, `src/guest_block.rs` | W^X `RxArena` (64 KiB slabs, `VirtualProtect` + `FlushInstructionCache`), intra-slab block chaining, `512 MiB` `GuestMemory` TLB, `BFM`/`ADD`/`SUB` ext, scalar FP16/FP32/FP64 (`FCVT`/`FCCMP`), 128-bit NEON + structure/lane/replicate `LD1..4`/`LD1R..4R`/`ST1..4` + `FCVTN`/`FCVTL` + element `FMLA`/`FMLS`/`FMUL`, EL0 `CNTFRQ`/`CNTVCT`/`CTR` `MRS`, ARMv8.3/8.5 HINT NOPs |
| **ELF64 Linker & Bionic/JNI** | `src/elf_dynlink.rs`, `src/bionic_jni_bridge.rs` | `DT_NEEDED`, `APS2` `DT_ANDROID_RELA` + `DT_RELR` + `R_AARCH64_IRELATIVE` IFUNC + `TLSDESC`, `DT_VERDEF`/`DT_VERNEED`/`DT_VERSYM`, **`904`** Bionic/NDK/EGL/GLES/MediaNDK/libc/libm imports (**`617`** `TrapId` stubs in `8 KiB` `TRAP_PAGE`), guest `JavaVM*` (`JNIInvokeInterface`) + `JNIEnv*` (`JNINativeInterface` slots `4..=232`), Bionic LP64 `__sF`, AArch64 `__va_list` & `jvalue*`, opt-in AAPCS64 `libm` |
| **EGL / GLES3 & Win32 UI** | `src/guest_gles_bridge.rs`, `src/main.rs` (`apk-run-ui`) | Software rasterizer + live **Intel UHD 620 ANGLE D3D11** parity (EGL 1.5 / GLES 3.0), visible Win32 `HWND` + `a64_wnd_proc` interactive click/typing/resize/`VK_ESCAPE` loop (verified E2E across child process), `EditText` hint/focus ring/caret, pure-Rust BMP/PPM capture |

### Phase 7S DBT Microbenchmark (`examples/block_bench.rs`)

- Single 64-instruction call: `interpreter` `9214.4 ns` vs `warm_cache` `401.6 ns`.
- Loop (1,203 guest instructions): `dbt_loop_ref` `259470.0 ns` vs `dbt_loop_warm_chained` `1984.0 ns`.

---

## Real-APK Verification Summary (Wave 22)

All third-party APKs were tested locally inside `a64_runtime`'s sandbox and are **not** included in this repository.

| APK | Type | Probe Steps | Current Stop / Highlight |
| :--- | :--- | ---: | :--- |
| `F-Droid.apk` (`org.fdroid.fdroid` 2.0.3, 12.8 MB, 3 DEX) | Official F-Droid (regression) | **4,851** | `apk-resource-label`: `F-Droid` |
| `com.termux_1002.apk` (`com.termux` 0.118.3, 108.6 MiB, 1 DEX) | Official F-Droid (regression) | **6,740** | `apk-resource-label`: `Termux` |
| `org.chromium.chrome.fdroid_819506004.apk` (`org.chromium.chrome.fdroid`, 370.8 MB, 7 DEX) | F-Droid Chromium | **149,332** | **`stop == None`** (`SplitCompatApplication.onCreate` -> `ChromeTabbedActivity.onCreate` -> `onStart` -> `onResume`); renders `512x384` `AngleD3D11` toolbar + `"Search or type URL"` `UrlBar` hint + progress bar + `compositor_view_holder`; interactive click & typing dispatch into `UrlBar`/`TextWatcher` callbacks |
| `Roblox-Silicate-2.750.2046-arm64.apk` (`com.roblox.client.silicate`, 140.54 MiB, 3 DEX) | **Third-party / modified** (NOT official Roblox) | **440,547** | **`stop == None`** (`Application.onCreate` -> `ActivitySplash.onCreate` -> `onStart` -> `onResume`); renders `512x384` `AngleD3D11` splash `ImageView` + horizontal `Loading` / `dotImage1..3` row |

### `lib/arm64-v8a/libchrome.so` & `libroblox.so` (In-Memory Sandboxed Only, Zero Host Execution)

- **`libchrome.so`** (`205.0 MiB` uncompressed, F-Droid Chromium):
  - **`684 / 684 (100.0%)`** imports resolved (`293,283` `DT_RELR`/`DT_ANDROID_RELA`/`TLSDESC`/`IRELATIVE` relocations).
  - **`3 / 3`** `DT_INIT_ARRAY` constructors + **`JNI_OnLoad(JavaVM*, void*)`** execute cleanly inside `DbtEngine`, returning **`JNI_VERSION_1_4` (`0x0001_0004`)**.
- **`libroblox.so`** (`111.9 MiB` uncompressed, `122.56 MiB` VA span, third-party `Roblox-Silicate-2.750.2046-arm64.apk`):
  - **`585 / 585 (100.0%)`** imports resolved (`604,382` `APS2` `DT_ANDROID_RELA` + `551` `JUMP_SLOT`s; `91 / 91` EGL/GLES; `PT_GNU_RELRO` sealed read-only).
  - **`2,376 / 2,376 (100.0%)`** `DT_INIT_ARRAY` constructors execute cleanly inside `DbtEngine` (`0` unsupported opcodes, `0` faults).
  - **`JNI_OnLoad(JavaVM*, void*)`** executes **`54,270,926`** AArch64 instructions and **`483,910`** Bionic/JNI trap calls (including all link-time dynamic initializers, FastFlag hash registration, `djinni::jniInit`, `TelemetryProtocol`, `NativeGLJavaInterface`, `20` JNI global refs, and `JNIMain` logcat diagnostics) cleanly inside `DbtEngine`, returning **`JNI_VERSION_1_6` (`0x0001_0006`)** in ~8.2s.

---

### Silicate startup diagnostics (Windows x64)

`apk-run-ui` still shows **Loading**, not a playable session. Three local release headless runs (512×384, ANGLE D3D11, 1,000,000 fuel) took 2.197 / 2.160 / 2.158 seconds versus 4.542 / 4.570 / 4.599 seconds for the prior local binary. This measures process startup through exit, not gameplay FPS. No third-party runtime code was imported for these changes.

For a bounded diagnostic only, set `A64_PROBE_IDLE_THREADS=1` in the child process. It runs queued guest threads when UI and executor queues empty; sleeping workers yield without resumption. On Silicate 2.750.2046 this reaches `AccessibleObject.getAnnotations()` at 449,205 steps. No host access or network permission is granted.

## Architecture

```mermaid
flowchart LR
    APK["APK / Split APKs (<=512 MiB)"] --> Reader["apk.rs + deflate.rs + apk_v2/v3"]
    Reader --> Meta["manifest.rs + arsc_label.rs + axml_layout.rs"]
    Reader --> DEX["dex.rs + apk_exec_probe.rs (Multi-DEX VM + JNI)"]
    Reader --> ELF["elf_dynlink.rs (ELF64 + APS2 + RELR + IFUNC)"]
    ELF --> Bridge["bionic_jni_bridge.rs (904 imports / 617 traps / JavaVM*)"]
    Bridge --> DBT["guest_dbt.rs (AArch64 -> x86-64 W^X JIT)"]
    DBT --> Mem["guest_mem.rs (512 MiB TLB + VFS)"]
    Bridge --> GLES["guest_gles_bridge.rs (ANGLE D3D11 / SW)"]
    DEX --> UI["apk-run-ui (Win32 HWND / BMP / PPM)"]
    GLES --> UI
```

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for module details and trust boundaries.

---

## Quick Start (Windows x86-64)

Requirements: Rust toolchain (`rustc 1.100.0`, `edition = "2024"`). No external crates are fetched.

```powershell
# Build release binary (offline, locked)
cargo build --offline --locked --release

# Run milestone 1 self-check
.\target\release\a64_runtime.exe

# Run owned fixture commands
.\target\release\a64_runtime.exe apk-smoke fixtures/smoke/smoke.apk
.\target\release\a64_runtime.exe elf-smoke fixtures/native/countdown.elf
.\target\release\a64_runtime.exe apk-manifest fixtures/launcher/launcher.apk
.\target\release\a64_runtime.exe apk-lifecycle fixtures/launcher/launcher.apk
.\target\release\a64_runtime.exe apk-preview fixtures/textview/textview.apk preview-new.svg

# Run multi-DEX probe or UI window / headless BMP capture on an APK
.\target\release\a64_runtime.exe apk-run-probe path\to\app.apk out.svg 100000
.\target\release\a64_runtime.exe apk-run-ui path\to\app.apk out.bmp 100000 --headless
.\target\release\a64_runtime.exe apk-run-ui path\to\app.apk
```

See [`docs/CLI-REFERENCE.md`](docs/CLI-REFERENCE.md) for all verified subcommands.

### Running Tests

Run these commands from the checkout root on Windows x86-64. The full library
gate exercises Windows-backed signature and digest verification and is not a
portable Linux gate. The library suite does not include integration tests; the
separate label suite runs on Linux too and uses only checked-in fixtures.

```powershell
cargo test --offline --locked --release --lib
cargo test --offline --locked --release --test apk_label_resource
```

To check the actual Windows Release executable with the same two owned label
fixtures, build it and run the read-only PowerShell gate:

```powershell
cargo build --offline --locked --release --bin a64_runtime
pwsh -NoProfile -File scripts/check-runtime-targets.ps1
```

The gate checks static resource-label output, not app launch or rendering.
Some stage integration suites include optional probes for local third-party APKs;
they are not part of this owned-fixture baseline.

> **Toolchain notes (`rustc 1.100.0` GNU on Windows):** Full-crate `cargo clippy` can stall on this toolchain; run per-file `rustfmt --edition 2024 --check` and isolated `clippy-driver --edition 2024 --test -D warnings`. Live ANGLE D3D11 tests expect Krita's bundled ANGLE DLLs (`C:\Program Files\Krita (x64)\bin`) and serialize access via `ANGLE_TEST_LOCK`.

---

## Offline Checks (Linux x86-64)

- [CPU reference checks](tools/cpu-reference/README.md): fixed AArch64 instruction cases.
- [Software-renderer checks](tools/software-renderer/README.md): headless drawing, blits, and readback.

Use a preinstalled Rust 1.100.1 toolchain. These checks need no APKs or full runtime build and do not test Windows, ANGLE, or Android devices.

## Documentation

- [`docs/README.md`](docs/README.md) — Documentation index
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — Module layout, DBT/linker/GLES pipeline, W^X and trust boundaries
- [`docs/CLI-REFERENCE.md`](docs/CLI-REFERENCE.md) — Verified `a64_runtime` CLI subcommands
- [`docs/STATUS-WAVES-1-18.md`](docs/STATUS-WAVES-1-18.md) — Swarm progression Waves 1–17 (+ unverified Wave 18 snapshot)
- [`docs/PRODUCTION-ROADMAP.md`](docs/PRODUCTION-ROADMAP.md) — Stages 0–5 engineering roadmap
- [`TARGET-ROBLOX.md`](TARGET-ROBLOX.md) & [`PLAN.md`](PLAN.md) — Project constraints and acceptance gates
- `PHASE-*-RESULTS.md` — Historical milestone evidence logs (Phases 1 through 7S)

---

## Non-Negotiable Constraints

- **Zero external crates** (`Cargo.toml` `[dependencies]` stays empty) and **clean-room Rust**.
- **No bundled Android OS image or GMS.**
- **No anti-cheat / Play Integrity / Remote Attestation bypass**, no DRM evasion, and no device-ID spoofing (`Settings$Secure.getString("android_id")` returns `null`).
- **No native host execution** of third-party APKs or `.so` binaries.
- **Honest reporting:** pure setup JNI stubs are explicitly logged as `[native-stub]`, and status dashboards are never presented as rendered vendor app UIs.
