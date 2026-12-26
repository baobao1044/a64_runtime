# Copilot instructions — `a64_runtime`

Clean-room Rust runtime (edition 2024, **zero external crates**) that loads, verifies and runs Android APK/XAPK files on Windows x86-64 without an Android OS image or GMS. DEX bytecode runs in an in-process VM. ARM64 `.so` code runs through an AArch64 → x86-64 dynamic binary translator (DBT). Guest code never runs natively on the host.

`AGENT.md` (Vietnamese) is the sub-agent brief, and this file includes its rules. For reference, use `docs/ARCHITECTURE.md` and `docs/CLI-REFERENCE.md`. `PHASE-*-RESULTS.md`, `docs/WAVE-*.md`, `evidence/` and the test counts in `README.md` describe past runs only. If they disagree with the current code and tests, trust the code and tests, and never report an old number as a new result.

## Build, test, lint

Run from the repo root in PowerShell on Windows x86-64. Always pass `--offline --locked`; the project measures `--release`. The local toolchain is rustc 1.100.0 GNU. CI pins `1.100.1-x86_64-pc-windows-msvc`.

```powershell
cargo build --offline --locked --release --bin a64_runtime          # -> target\release\a64_runtime.exe
cargo test  --offline --locked --release --lib                       # unit tests in src/ only; does NOT run tests/
cargo test  --offline --locked --release --test apk_label_resource   # one integration suite = tests/<name>.rs

# Single test (unit tests need the full module path)
cargo test --offline --locked --release --lib ui_vm::tests::output_is_guest_data_and_fuel_counts_instructions -- --exact
cargo test --offline --locked --release --test stage1b_dex_runtime application_lifecycle_precedes_activity_in_probe_cli -- --exact
cargo test --offline --locked --release --lib -- --list              # discover test names

# Release-exe gate: checks static resource labels only, not app launch
pwsh -NoProfile -File scripts/check-runtime-targets.ps1

# Python/Tk frontend (stdlib only; build the release exe first)
python -m unittest discover -s runtime_frontend
py -3 -B runtime_frontend/test_controller.py Actions.test_real_guest_changes_with_fixture -v   # flat-import module: run as a script
py -3 -B -m unittest runtime_frontend.test_nested_preview.StaticNestedFormatTest.test_nested_flow_and_caption_decode -v   # package-import module
```

- Run the smallest command that covers the change. Rebuild the release exe before checking CLI or frontend behavior.
- **Frontend test imports:** the modules use two import styles.
  - `test_controller`, `test_live_log`, `test_portable_input` and `test_widgets` use flat imports (`from controller import …`). Run them as scripts or through `discover -s runtime_frontend`; `-m unittest runtime_frontend.<module>` fails for them.
  - `test_nested_preview` imports `runtime_frontend.*`, so run it with `-m unittest` from the repo root.
  - The real-worker tests in `test_binder_ui_viewer` are skipped unless `VMEM_BINDER_UI_REAL_TEST=1` is set.
- **Formatting:** `cargo fmt --check` crashes with 0xC0000005 on the local toolchain, so check files one at a time with `rustfmt --edition 2024 --check src\<file>.rs`. rustfmt also hits that crash on `src\apk_exec_probe.rs` even when the file is clean; read its `Diff in` output instead of the exit code. `src\tls_exec.rs` mounts its fixture without `#[rustfmt::skip]`, so rustfmt reports diffs in `fixtures\arm_tls_contexts\owned_tls_contexts.rs`. Those diffs already exist; don't reformat fixture files.
- **Lint:** a full-crate `cargo clippy` can stall. The README's fallback is an isolated `clippy-driver --edition 2024 --test -D warnings`. Keep builds at zero warnings.
- **Linux-only offline checks** (no APKs and no full build): `CARGO_TARGET_DIR=target/cpu-reference cargo test --offline --locked --manifest-path tools/cpu-reference/Cargo.toml` and `sh tools/software-renderer/check.sh /abs/path/to/rustc`.

## Architecture

How one APK becomes pixels (files are in `src/`):

1. `apk.rs` (bounded ZIP reader), `deflate.rs`, `apk_v2.rs`/`apk_v3.rs` (signature verification) and `split_set.rs`. `.xapk`/`.apks` bundles go through `load_xapk_bundle` in `apk_exec_probe.rs`.
2. `manifest.rs`, `arsc_label.rs` (`resources.arsc`), `axml_layout.rs` (binary layout XML) and `ui_assets.rs` (PNG/vector drawables).
3. `dex.rs` parses DEX. **`apk_exec_probe.rs`** is the general multi-DEX VM (`Vm`) and lifecycle driver:
   - `run_apk_probe` backs the `apk-run-probe` command.
   - `ProbeSession` holds a live session.
   - `ApkUiController` backs `apk-run-ui`. It runs Application → Activity `onCreate`/`onStart`/`onResume` and dispatches live clicks and typing.
4. `System.loadLibrary` goes to `elf_dynlink.rs` (ELF64 loader/linker: RELA/RELR/APS2/IFUNC/TLSDESC/symbol versioning), then to `bionic_jni_bridge.rs` (`BionicJniBridge`).
5. Imported Bionic/NDK/EGL/GLES/JNI functions resolve to `[BRK #id; RET]` stubs in the trap page at `TRAP_BASE`. The call sequence:
   - `DbtEngine::run_with_traps` (`guest_dbt.rs`) stops with `DbtStop::Trap`.
   - `BionicJniBridge::dispatch_trap` services the call (AAPCS64 arguments) and writes X0.
   - Execution resumes at X30.

   Native → Java JNI calls re-enter the DEX VM through `JniHostCallbacks`.
6. `guest_gles_bridge.rs` (`GuestGlesContext`) renders with a software rasterizer or host ANGLE D3D11. `run_apk_ui_cmd` in `main.rs` owns the Win32 window and headless BMP output.

Cross-file structure:

- **DBT layers (`guest_dbt.rs`):**
  - `DbtOp`, with `decode_dbt`/`decode_dbt_ext`, defines the decoded instruction set.
  - The reference interpreter `step_dbt*`/`run_dbt_ref*` is the source of truth for semantics.
  - The JIT `DbtEngine` lives in `#[cfg(all(windows, x86_64))] mod win64`. It uses the W^X `RxArena` from `guest_block.rs`, chains blocks, and checks fuel at block entry. Budget exits, faults and BRKs replay through the interpreter.
  - Non-Windows builds get an interpreter-only `DbtEngine`.
  - `GuestMemory` (`guest_mem.rs`) enforces page permissions and the 512 MiB cap.
- **Strict profiles:** `dex_vm.rs`, `portable_dex_vm.rs`, `dex_decode.rs`, `dex_scalar_cfg.rs`, `guest_machine.rs`, and the `signed_*`, `binder_*`, `portable_*` and `*_vm.rs` modules are narrow, fixture-specific paths behind the `*-verified` CLI commands. Tests lock in their exact errors and negative controls, so don't generalize them. Extend `apk_exec_probe.rs` instead, and check callers before touching shared code.
- **Milestone-1 path:** `Op` in `lib.rs`, plus `decode.rs`, `reference.rs`, `native.rs` and `emit.rs`, back the no-argument self-check and `tests/differential.rs`. `tests/oracle/oracle.py` uses Unicorn and llvm-mc to cross-check them through `examples/oracle_driver.rs`.
- **CLI (`main.rs`):** commands with variable argument counts are dispatched early with `if first == "..."`. Everything else goes through a tuple `match` on up to four arguments. Default fuel is 600000 for `apk-run-ui` and 4096 for `apk-run-probe`; both cap at `apk_exec_probe::MAX_FUEL` (1,000,000).
- **Frontend (`runtime_frontend/`, Python/Tk):** spawns `target\release\a64_runtime.exe` worker processes and accepts only fixtures pinned by SHA-256. It is not an APK launcher.
- **Sources shared via `#[path]`:**
  - `tools/cpu-reference` compiles `src/guest_{cpu,decode,dbt,machine,mem}.rs` directly.
  - `tools/software-renderer` compiles `src/guest_gles_bridge.rs` and `src/guest_mem.rs`.
  - Outside `cfg(windows)` code, those files may only `use crate::` modules from the same set.
  - `check.sh` looks up its 20 renderer tests by exact name, so don't rename them.

### Where to start

| Task | Read first (`src/`) |
|---|---|
| APK, signatures, splits | `apk.rs`, `apk_v2.rs`, `apk_v3.rs`, `split_set.rs`; XAPK: `load_xapk_bundle` |
| Manifest, labels, layouts, images | `manifest.rs`, `arsc_label.rs`, `axml_layout.rs`, `ui_assets.rs` |
| DEX, lifecycle, events | `dex.rs`, `dex_decode.rs`; for `apk-run-probe`/`apk-run-ui` start at `ApkUiController` in `apk_exec_probe.rs` |
| ELF, Bionic, JNI | `elf_dynlink.rs`, `bionic_jni_bridge.rs` |
| ARM64 instructions, memory, DBT | `guest_decode.rs`, `guest_mem.rs`, `guest_block.rs`, `guest_dbt.rs` |
| Graphics, window | `guest_gles_bridge.rs`; `run_apk_ui_cmd` and the Win32 code in `main.rs` |

`apk_exec_probe.rs` (~1.9 MB), `bionic_jni_bridge.rs`, `guest_gles_bridge.rs`, `guest_dbt.rs`, `portable_dex_vm.rs` and `dex.rs` are huge. Find code by function name or descriptor string and read only ranges, never the whole file.

## Conventions

**Modeling framework APIs (`apk_exec_probe.rs`).** Java/Android APIs are `match` arms keyed on exact DEX descriptors `(class, name, proto)`, such as `("Landroid/net/Uri;", "parse", "(Ljava/lang/String;)Landroid/net/Uri;")`. Most live in `Vm::try_framework_hook`; helpers such as `handle_collection_op` hold the rest.
- Return `Ok(Some(CallOutcome::Returned(..)))`.
- Raise Java-visible errors with `CallOutcome::Thrown(self.alloc_exception("Ljava/lang/NullPointerException;", ..)?)`.
- Log every hook with `self.record_call(format!("hook ..."))`.
- Tag host-denied behavior `[sandboxed]` and pure setup JNI stubs `[native-stub]`.
- Put sizable new features in child modules under `src/apk_exec_probe/` (`use super::*;` plus an `impl Vm<'_>` block of `pub(super)` functions), like `annotations.rs` and `generic.rs`.

**Adding a Bionic/NDK/GLES import (`bionic_jni_bridge.rs`).** Update five places together:
1. Add a `TrapId` variant with the next explicit `u16` discriminant.
2. Append it to `TrapId::ALL` and bump the array length. Stubs are written only from `ALL`.
3. Map it in `TrapId::from_imm`.
4. Map the symbol name in `bionic_imports()`.
5. Implement it in `dispatch_trap`.

The trap page holds 1,024 stubs.

**Adding an AArch64 instruction (`guest_dbt.rs`).**
1. Add a `DbtOp` variant and its decoding.
2. Define its semantics in the reference `step_dbt*` interpreter.
3. Lower it in `win64::compile_block`. That emitter `match` has no catch-all, so a missing arm won't compile.

Tests compare the JIT against the interpreter (`tests/guest_dbt.rs`, `tests/stage2b_dbt_isa.rs`).

**Fail closed and stay bounded.** Every parser and VM has explicit `MAX_*` limits and a fuel budget. An unsupported class, API or opcode must produce an explicit stop or error (`ProbeError` via `err("...")`). Never fabricate output or guess a value; for example, never infer a label from a file name. Never:
- raise memory or fuel caps
- disable W^X
- skip signature checks
- execute guest code natively
- add special cases keyed on an APK name

**Hard constraints.**
- Keep `[dependencies]` empty. Use only `std` plus explicit Win32 FFI (kernel32, user32, ws2_32, and ANGLE DLLs loaded at runtime).
- Never bundle Android or GMS.
- Never bypass anti-cheat, attestation or DRM, and never spoof device identity: `Settings$Secure.getString("android_id")` returns `null` and `__system_property_get` returns an empty value.
- Guest file access stays inside the in-memory VFS, and network calls fail closed.

**Honest reporting.** `stop == None`, a successful `JNI_OnLoad`, or a rendered frame does not prove an app works. Say whether a run was headless or used a real window, and whether rendering was software or ANGLE. Never present a status dashboard as the app's UI.

## Tests and fixtures

- Unit tests are inline `#[cfg(test)] mod tests` blocks. Their names are sentences stating the guarantee, e.g. `no_label_or_invalid_zip_never_yields_a_guessed_name`.
- Owned ARM64 fixture tests are `.rs` files under `fixtures/<dir>/`. They are mounted into the module they test with `#[cfg(test)] #[rustfmt::skip] #[path = "../fixtures/<dir>/<file>.rs"] mod <name>;` and start with `use super::*;`, so their test paths look like `bionic_jni_bridge::owned_pbuffer::<test>`. The sibling `probe.py` reassembles `batch.S` with llvm-mc and compares it to the file's `WORDS` constant, so keep the two in sync.
- Integration tests in `tests/` embed fixtures with `include_bytes!("../fixtures/...")` and spawn the CLI via `env!("CARGO_BIN_EXE_a64_runtime")`. The DEX-runtime suites `stage1b_dex_runtime.rs` and `r2_dex_alu_and_layout.rs`:
  - hand-assemble DEX, manifest and ZIP with per-file `DexBuilder`/`build_zip` helpers (there is no shared `tests/common`),
  - call `run_apk_probe(&apk, fuel)`,
  - assert `report.stop.is_none()`.
- Third-party APK probes look for hard-coded paths such as `C:\Users\Admin\Downloads\Roblox-Silicate-2.750.2046-arm64.apk` and silently `return` when the file is missing, so a pass doesn't prove they ran. Tests that need pinned external artifacts are marked `#[ignore = "..."]` and read `A64_*` environment variables (e.g. `A64_WAVE36_POCKET_APK`) that `scripts/*.py` or `fixtures/*/probe.py` drivers set.
- ANGLE DLLs are found via `A64_ANGLE_DIR`, falling back to `C:\Program Files\Krita (x64)\bin`. Krita's ANGLE crashes when EGL contexts run concurrently, so `AngleBackend` allows one instance per process and tests serialize with `lock_angle_test()` (`ANGLE_TEST_LOCK`).
- Binary fixtures are built with pinned real toolchains (AAPT2, javac + D8, apksig, llvm-mc/Clang), not by this project's own code. Each fixture has a README, a `provenance.json` and a `build_fixture.py` or `verify.py`. Fixture SHA-256 values are pinned in tests, `scripts/check-runtime-targets.ps1` and `runtime_frontend`, so changing a fixture means re-pinning everywhere. Prefer existing owned fixtures for new tests.
- Never commit third-party APKs, `target/`, or captures and logs. `*.bmp`, `*.ppm`, `*.log` and the local Vietnamese work log `log-lam-viec.txt` are gitignored.
- `A64_PROBE_IDLE_THREADS=1` is a diagnostic-only switch: queued guest threads run when the UI and executor queues are empty.

## CI

Each `.github/workflows/a64-wave-*.yml` runs only on pushes to its own `dot/a64-runtime-wave-N` branch, and there is no general PR CI. Many workflows download immutable artifacts by run/artifact ID with digest checks and drive `scripts/*-wave*.py`; some also pin a runtime commit SHA. Actions are pinned by full commit SHA.

## Working agreement (from `AGENT.md`)

- Before editing, identify the command or test that reproduces the issue, the expected result, and the assigned scope.
- When changing logic, add a small regression case close to the bug.
- If you need to change a shared API, or a file another agent is editing, tell the lead first.
- Handoff: list the files changed, the behavior change, the commands actually run with their results, and anything unverified or blocked.
