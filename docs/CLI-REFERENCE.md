# CLI Reference

Binary: `target\release\a64_runtime.exe` (built with `cargo build --offline --locked --release`).

## General APK & ELF Commands

| Command | Description |
| :--- | :--- |
| `a64_runtime` | Runs Milestone 1 AArch64 -> x86-64 countdown loop self-check |
| `a64_runtime apk-run-ui <file.apk\|.xapk> [out.bmp] [fuel] [--size WxH] [--advance-ms N] [--headless]` | Boots a live `ProbeSession` (`Application.onCreate` -> `Activity.onCreate` -> `onStart` -> `onPostCreate` -> `onResume` -> `onPostResume`, supporting both single APKs and multi-split `.xapk`/`.apks` bundles), builds `UiBox` scene from live visible `ui_tree` (or splash status dashboard), and renders via ANGLE D3D11 / software. `--advance-ms N` advances the virtual clock once before the first frame, including in headless mode. Visible windows also advance it by elapsed frame time. Apps declaring `MANAGE_EXTERNAL_STORAGE` that open their own `MANAGE_APP_ALL_FILES_ACCESS_PERMISSION` settings get a sandbox-only choice. The default is denied. Clicking `ALLOW IN SANDBOX` changes the virtual storage status for this session only and never grants host file access. Each tick runs up to 32 callbacks within existing fuel if a UI task is due. `--headless` uses hidden `HWND`, writes `out.bmp` (`512x384`), and exits `0`; without `--headless`, opens a visible Win32 window (`ESC` or close button exits; mouse clicks dispatch live `OnClickListener`/`performClick` into `Vm`, and keyboard input types live text into `EditText`/`UrlBar`). Default `fuel=600000`, max `1000000`, APK/bundle cap `512 MiB`. |
| `a64_runtime apk-run-probe <file.apk\|.xapk> [out.svg] [fuel]` | Executes launcher Activity across multi-DEX units (single APK or multi-split `.xapk`/`.apks` bundle), inflates layout XML on `setContentView`, optionally emits SVG. Default `fuel=4096`, max `1000000`, APK/bundle cap `512 MiB`. |
| `a64_runtime apk-smoke <file.apk>` | Bounded APK ZIP & DEX smoke inspection (`<=512 MiB`) |
| `a64_runtime apk-inventory <file.apk>` | Metadata inventory: DEX names, native ABIs, compression stats (`<=512 MiB`) |
| `a64_runtime apk-manifest <file.apk>` | Parses binary `AndroidManifest.xml`, resolves launcher & `<activity-alias>` (`<=512 MiB`) |
| `a64_runtime apk-resource-label <file.apk>` | Resolves application label via `resources.arsc` (`<=512 MiB`) |
| `a64_runtime apk-verify-v3 <file.apk> <sdk>` | Verifies APK Signature Scheme v3 against modeled Android SDK (`<=512 MiB`) |
| `a64_runtime apk-lifecycle <file.apk>` | Bounded launcher constructor / `onCreate` smoke on owned fixtures |
| `a64_runtime apk-preview <file.apk> <out.svg>` | Emits guest-driven `TextView` preview SVG (refuses existing output) |
| `a64_runtime apk-preview-verified <file.apk> <out.svg>` | Same as `apk-preview` with signature verification |
| `a64_runtime elf-smoke <file.elf>` | Static/bounded ELF64 smoke check |
| `a64_runtime elf-state <file.elf>` | Extended ELF64 state inspection |
| `a64_runtime elf-dbt <file.elf> [fuel]` | Runs ELF64 guest instructions through `DbtEngine` |
| `a64_runtime elf-tls-smoke <file.elf>` | `PT_TLS` Variant I smoke test |
| `a64_runtime jni-smoke <file.apk>` | Isolated owned JNI fixture smoke |
| `a64_runtime jni-env-smoke <file.apk>` | Isolated owned `JNIEnv` callback smoke |

The generic DEX probe has a deliberately fixed modeled `Locale.ROOT`
FORMAT default for `DecimalFormatSymbols.getInstance()` and its two
character getters: decimal `.` (U+002E) and grouping `,` (U+002C). Each factory
call returns a fresh typed guest object. The probe does not consult host or
user locales and does not implement the `Locale` API, locale overloads,
constructors, setters, currency or number formatting. Other
`DecimalFormatSymbols` calls remain unsupported.

## Verified Split & Fixture-Specific Commands

Checked directly against `src/main.rs`:

- `apk-splits <base.apk> <split...>` / `apk-splits-verified <base.apk> <split...>`
- `apk-split-dex-verified <base.apk> <split...>`
- `apk-split-asset-verified <base.apk> <split...>`
- `apk-shader-source-verified <base.apk> <split...>`
- `apk-run-dex-portable-verified <file.apk> <input> [fuel]`
- `apk-portable-unsupported-verified <file.apk> <input> [fuel]`
- `apk-run-dex-fields-verified <file.apk> <input> [fuel]`
- `apk-run-dex-activity-verified <file.apk> [fuel]`
- `apk-run-dex-multidex-verified <file.apk> [fuel]`
- `apk-portable-text-verified <file.apk> <sha256> [fuel]`
- `apk-portable-input-verified <file.apk> <sha256> [fuel]`
- `apk-binder-activity-verified <file.apk>` / `apk-binder-activity-trace-verified <file.apk>`
- `apk-binder-client-verified <file.apk>` / `apk-binder-ui-verified <file.apk>`
- `apk-service-worker-verified <file.apk>`
- `apk-loopback-verified <file.apk> <peer>` / `apk-loopback-tcp-verified <file.apk> <peer>`
- `apk-click-verified`, `apk-click-cfg-verified`, `apk-click-jni-verified`, `apk-click-arg-jni-verified`, `apk-click-session-verified`
- `apk-ui-jni-verified <file.apk> <frame.svg>`
- `jni-plt-verified <file.apk>`
- `apk-session <file.apk> <root> <out>` / `apk-heartbeat <file.apk>`
