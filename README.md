# `a64_runtime`

Clean-room Rust (`edition = "2024"`, **0 external crates**) runtime experiment for loading, verifying, dynamically translating (AArch64 -> x86-64), and running standalone Android APKs directly on Windows x86-64 — **without** bundling an Android OS image or Google Mobile Services (GMS).

> **Honest Status (Wave 17 verified baseline):** **805 / 805** release tests passing (`rustc 1.100.0`, 0 warnings, 0 clippy lints, 0 external dependencies).
> Neither official unmodified **Chrome Android** nor official **Roblox** runs end-to-end yet. Third-party test APKs are strictly sandboxed inside `a64_runtime`'s VM/DBT/in-memory VFS and are **never** executed natively on Windows.
>
> **WIP note:** Working tree contains unverified **Wave 18** edits (`tests/stage2b_native_bionic.rs`, `src/guest_gles_bridge.rs`, `src/main.rs`, `tests/stage4_gles_angle.rs`, `src/guest_dbt.rs`, `tests/stage2b_dbt_isa.rs`) that were paused before running the Wave 18 release gate.

**Wave 73 CI evidence.** On hosted Windows and Linux x64, the [Wave 73 run](https://github.com/baobao1044/a64_runtime/actions/runs/51029772911) passed the project's ARM64 math-to-pixel fixture, software GLES regression, and release-mode library tests. A [separate Windows run](https://github.com/baobao1044/a64_runtime/actions/runs/51033938468/job/157564782118) pinned [the same runtime revision](https://github.com/baobao1044/a64_runtime/commit/3b6b24817a955250041a21715e68508b8876d1dc) and verified overlapping Settings sessions and Vietnamese text in hidden Tk widgets. Neither run tested a visible Windows desktop, a personal PC, or an Android device.

---

## Core Capabilities

| Layer | Key Modules | Verified State (Wave 17) |
| :--- | :--- | :--- |
| **APK / ZIP / Signatures** | `src/apk.rs`, `src/deflate.rs`, `src/apk_v2.rs`, `src/apk_v3.rs`, `src/split_set.rs` | Up to **256 MiB** APK (`512 MiB` split set); `inflate_raw` limits **128 MiB** compressed / **256 MiB** inflated; APK v2/v3 verification; zipalign 4 B / 4 KiB / 16 KiB `.so` padding |
| **Manifest & Resources** | `src/manifest.rs`, `src/arsc_label.rs`, `src/axml_layout.rs` | Binary `AndroidManifest.xml` (`<activity-alias>` resolution), `resources.arsc` (`131,072` strings, `65,536` entries, styles, `TYPE_REFERENCE` depth 8), binary XML layout inflation |
| **DEX Bytecode & Framework VM** | `src/dex.rs`, `src/apk_exec_probe.rs`, `src/dex_vm.rs`, `src/portable_dex_vm.rs` | DEX `035`–`039` multi-DEX; ALU/wide/arrays/switches/`try-catch`/`<clinit>`; collections, `Optional`, bounded `Pattern`/`Matcher`, `ThreadLocal`, `LinkedBlockingQueue`, `Intent`, `Bundle`, `Resources`, `Settings` (no ID spoofing), `Log`, `Class.newInstance` |
| **AArch64 -> x86-64 DBT** | `src/guest_dbt.rs`, `src/guest_mem.rs`, `src/guest_block.rs` | W^X `RxArena` (64 KiB slabs, `VirtualProtect` + `FlushInstructionCache`), intra-slab block chaining, `256 MiB` `GuestMemory` TLB, scalar FP32/FP64, 128-bit NEON, ARMv8.3/8.5 HINT-space NOPs (`PACIASP`/`BTI`/`XPACLRI`) |
| **ELF64 Linker & Bionic/JNI** | `src/elf_dynlink.rs`, `src/bionic_jni_bridge.rs` | `DT_NEEDED`, `APS2` `DT_ANDROID_RELA` SLEB128 (`604,382` relocs decoded on `libroblox.so`), `DT_VERDEF`/`DT_VERNEED`/`DT_VERSYM`, `614` Bionic/NDK/EGL/GLES/MediaNDK/libc/libm imports (`492` stubs in `8 KiB` `TRAP_PAGE`), sandboxed in-memory VFS, cooperative pthreads |
| **EGL / GLES3 & Win32 UI** | `src/guest_gles_bridge.rs`, `src/main.rs` (`apk-run-ui`) | Software rasterizer + live **Intel UHD 620 ANGLE D3D11** parity (EGL 1.5 / GLES 3.0), opt-in visible Win32 `HWND` + `a64_wnd_proc` event pump + resize, pure-Rust BMP/PPM capture, 2D UI boxes & 5x7 ASCII bitmap font |

### Phase 7S DBT Microbenchmark (`examples/block_bench.rs`)

- Single 64-instruction call: `interpreter` `9214.4 ns` vs `warm_cache` `401.6 ns`.
- Loop (1,203 guest instructions): `dbt_loop_ref` `259470.0 ns` vs `dbt_loop_warm_chained` `1984.0 ns`.

---

## Real-APK Verification Summary (Wave 17, `fuel = 100000`)

All third-party APKs were tested locally inside `a64_runtime`'s sandbox and are **not** included in this repository.

| APK | Type | Probe Steps | Current Stop / Highlight |
| :--- | :--- | ---: | :--- |
| `F-Droid.apk` (`org.fdroid.fdroid` 2.0.3, 12.8 MB, 3 DEX) | Official F-Droid (regression) | **4,851** | `System.getSecurityManager()` (`apk-resource-label`: `F-Droid`) |
| `com.termux_1002.apk` (`com.termux` 0.118.3, 108.6 MiB, 1 DEX) | Official F-Droid (regression) | **6,740** | `Float.valueOf(F)` (`apk-resource-label`: `Termux`) |
| `Roblox-Silicate-2.750.2046-arm64.apk` (`com.roblox.client.silicate`, 140.54 MiB, 3 DEX) | **Third-party / modified** (NOT official Roblox) | **19,381** | Reached `ActivitySplash.onCreate(Bundle)` & `rbx.AppManager.initialize()`, real `Log.*` lines, `[native-stub]` pure setup setters, `Class.newInstance(AppImplementations)`. Stopped at `NullPointerException` before `setContentView(0x7f0c0022)` because `Application.onCreate()` is not yet invoked before launcher `Activity.onCreate`. |

### `lib/arm64-v8a/libroblox.so` (In-Memory Sandboxed Only, Zero Host Execution)

From the local third-party `Roblox-Silicate-2.750.2046-arm64.apk` (`111.9 MiB` uncompressed, `122.56 MiB` VA span):

- **Relocations:** `604,382` `APS2` `DT_ANDROID_RELA` + `551` `JUMP_SLOT`s relocated cleanly in `GuestMemory`; `PT_GNU_RELRO` sealed read-only.
- **Unresolved imports (`UNDEF_SYMS`):** **`585 / 585 (100.0%)`** resolved against `BionicJniBridge` (`unresolved_imports = []`).
- **EGL / GLES coverage:** **`91 / 91 (100.0%)`** (17 EGL + 74 GLES).
- **DBT static decode:**
  - `JNI_OnLoad`: **`765 / 765 (100.0%)`**
  - `DT_INIT_ARRAY[0..10]`: **`388 / 388 (100.0%)`**
  - `DT_INIT_ARRAY[0..100]`: **`7,084 / 7,084 (100.0%)`**
  - `DT_INIT_ARRAY[0..2376]` (all 2,376 ctors): **`170,135 / 170,166 (99.98%)`**
- **Live sandboxed ARM64 constructor execution (`DbtEngine::run_with_traps`, Wave 17):**
  - `DT_INIT_ARRAY[0]` (`0x12a3d284`): **OK** (`17` insns, `1` trap)
  - `DT_INIT_ARRAY[2]` (`0x129fa614`): **OK** (`7,244` insns, `189` traps)
  - `DT_INIT_ARRAY[1]`, `[3]`, `[4]`: stopped at missing opcode (`0x6ee04440`, `0x9b497d08`) or `10,000`-insn test budget (`[3]` ran `9,529` insns).

---

## Architecture

```mermaid
flowchart LR
    APK["APK / Split APKs"] --> Reader["apk.rs + deflate.rs + apk_v2/v3"]
    Reader --> Meta["manifest.rs + arsc_label.rs + axml_layout.rs"]
    Reader --> DEX["dex.rs + apk_exec_probe.rs (Multi-DEX VM)"]
    Reader --> ELF["elf_dynlink.rs (ELF64 + APS2 + VERDEF)"]
    ELF --> Bridge["bionic_jni_bridge.rs (614 imports / 492 traps)"]
    Bridge --> DBT["guest_dbt.rs (AArch64 -> x86-64 W^X JIT)"]
    DBT --> Mem["guest_mem.rs (256 MiB TLB + VFS)"]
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
