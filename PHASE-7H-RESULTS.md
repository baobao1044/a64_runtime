# Phase 7H: APK resource labels and Windows control window

**Passed** (Windows, 2026-12-18): unsigned, first-party resource archives produced by AAPT2 have byte-identical binary manifests, both reference `0x7f010001`, and each resolves to the Unicode string chosen at package build time. This is metadata inspection, not application execution.

| Artifact | Rust release result |
| --- | --- |
| fixtures/arsc_label/label-A.apk | Café 42 ☀ |
| fixtures/arsc_label/label-B.apk | Chào 99 ☂ |

The resolver follows the typed application label, not an arbitrary or first string. Missing label, invalid root table, invalid archive or unresolved resource ID is an error. Scope: stored, checked resource table; simple strings in supported default configurations. Not a general Android resource manager and not verification that arbitrary archives are signed or launchable.

Reproduce: `cargo fmt --all -- --check`; `cargo test --offline --locked --release --quiet` (561 passed, zero ignored); `cargo clippy --offline --locked --all-targets -- -D warnings` (passed after correcting chunk iteration); `cargo build --release --offline --locked --bin a64_runtime`. Compare both APKs independently using `pwsh -NoProfile -File scripts/check-runtime-targets.ps1`. Both PowerShell 5.1 and PowerShell 7 recovered the correct UTF-8 strings, and both rejected the old executable lacking the command.

**Windows frontend:** `py -3 -B runtime_frontend/window.py`. Inspect an APK for its label or explicitly run one of two SHA-256-pinned signed first-party JNI fixtures, returning guest values 42 and 99 from different frames. No arbitrary APK launch, no invented response. `py -3 -B runtime_frontend/test_controller.py -v`: four independent controller tests, including malformed/missing/wrong input, cancel, timeout and bounded output. Separately 16 real Tk button invocations on the local Windows event loop (withdrawn window) completed without leaving controls busy. This is a Windows control panel, not an Android window or proof of vendor-app UI.

**Next:** package a real Activity compiled by D8 which binds its TextView using a resource ID, then prove the guest chooses the correct string and the resulting frame changes for A/B without substituting an application label. Compare before progressing to a rendered Android surface. Official Chrome Android and Roblox have not been run. No authorized official package set was found in this checkout. Read `docs/LOCAL-TARGET-PREFLIGHT.md` and `TARGET-ROBLOX.md` before making compatibility claims.
