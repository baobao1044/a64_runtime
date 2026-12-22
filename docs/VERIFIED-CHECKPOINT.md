# Verified runtime checkpoint · 2026-12-22

This supersedes the [Wave 54 checkpoint](https://github.com/baobao1044/a64_runtime/blob/675e16f58e3cbcb9009dff676767d73e427c30bf/docs/VERIFIED-CHECKPOINT.md). **Current published runtime source:** [Wave 73](https://github.com/baobao1044/a64_runtime/commit/3b6b24817a955250041a21715e68508b8876d1dc). The Windows demo ZIP below is an older Wave 37 build, not a distribution of Wave 73.

## What passed

| Scope | Verified result |
| --- | --- |
| Release library, exact Wave 73 | [Locked Rust 1.100.1 matrix](https://github.com/baobao1044/a64_runtime/actions/runs/51029772911): [Windows x64](https://github.com/baobao1044/a64_runtime/actions/runs/51029772911/artifacts/17534678510) **679 passed, 0 failed, 20 ignored**; [Linux x64](https://github.com/baobao1044/a64_runtime/actions/runs/51029772911/artifacts/17533424317) **649 passed, 0 failed, 41 ignored**. Neither run filtered tests. |
| Signed Settings, exact Wave 73 | [Wave 74 Windows receipt](https://github.com/baobao1044/a64_runtime/actions/runs/51031445542/artifacts/17535017425): actual worker and withdrawn Tk show Settings 0 → 1 → 2 → Summary: 2 → Back to Settings 2 → 3 → Summary: 3; stale callbacks are rejected and a cold restart shows 0. |
| Signed JNI `jint`, exact Wave 73 | The [same Windows Release executable](https://github.com/baobao1044/a64_runtime/actions/runs/51031445542/artifacts/17535017425) ran the original signed owned click fixture twice. DEX passed arguments 1 and 2 to the checked ARM64 guest PLT path and returned Button labels 8 and 9. This path uses reference interpretation, not a Win64 JIT measurement. |
| Private JNI `jlong` contrast | [Wave 68 private test](https://github.com/baobao1044/a64_runtime/actions/runs/51017680711) carried negative and >32-bit native return values through DEX wide instructions with an explicit test-only binding. [Ordinary Wave 73 Release](https://github.com/baobao1044/a64_runtime/actions/runs/51031445542/artifacts/17535017425) refused the exact control at its native call, with no frame. This does not run the signed Garden Tally app. |
| Owned native components and graphics | [Wave 69 / exact Wave 68](https://github.com/baobao1044/a64_runtime/actions/runs/51019093480) measured combined ELF PT_TLS and pthread key data in synchronous logical guest threads. [Wave 73](https://github.com/baobao1044/a64_runtime/actions/runs/51029772911) chained real ARM64 `sinf` → `fmodf` → `glClearColor`, preserving negative zero and producing exact software RGBA `[59,128,223,255]`. Windows used native DBT; Linux used reference interpretation. The [Wave 74 receipt](https://github.com/baobao1044/a64_runtime/actions/runs/51031445542/artifacts/17535017425) separately confirms native Win64 direct `dup` on the modeled in-memory VFS. |

The original signed **Pocket Rally** (`ScoreActivity$1.<init>(ScoreActivity,int)`), **Daymark** (unsupported class flags), and **Garden Tally** (`TextView.setTextSize(float)` / DEX type `F`) all [stopped before a frame on exact Wave 73](https://github.com/baobao1044/a64_runtime/actions/runs/51031445542/artifacts/17535017425). No visible desktop, Android device or emulator, runtime ANGLE, hardware GPU, or host-thread parallelism was qualified. [Default MSVC](https://github.com/baobao1044/a64_runtime/actions/runs/51022221141) and [one opt-in LLD recipe](https://github.com/baobao1044/a64_runtime/actions/runs/51024172874) differed in PE metadata in paired Wave 68 builds; no bitwise Windows reproducibility claim.

## Try the older Windows x64 demo

Source: [Wave 37](https://github.com/baobao1044/a64_runtime/commit/855f1635e6dfe4f0f1d2b6f3bde434d68b85e232). Download both; the ZIP does not include the APK, Python, or runtime DLLs.

| Download | Verify this file | Actions expiry (UTC) |
| --- | --- | --- |
| [Wave 37 demo ZIP](https://github.com/baobao1044/a64_runtime/actions/runs/50969458599/artifacts/17509432944) | Raw ZIP, **1,271,727 bytes**; SHA-256 `efa3c3264e27dcf3dcaa54956aa80e0aabb131022a47628a4fdce9cf3bc4fb1f` | **2027-01-21 04:10:45** |
| [Original signed Settings artifact](https://github.com/baobao1044/a64_runtime/actions/runs/50858470631/artifacts/17462832469) | Extract **`settings-summary.apk`**, **10,359 bytes**; SHA-256 `0aaed041ef79486c8eb000faa1540dcb685ac2dc7012af878cbc4190ec415dd9` | **2027-01-20 17:31:13** |

Use Windows x64 and 64-bit Python with Tkinter; no pip packages are needed. This exact ZIP passed withdrawn Tk with [Python 3.15.3 / Tk 9.0.5](https://github.com/baobao1044/a64_runtime/actions/runs/50969458599/artifacts/17510406043) and, as a legacy compatibility check, [Python 3.10.11 / Tk 8.6.12](https://github.com/baobao1044/a64_runtime/actions/runs/50969458599/artifacts/17508634679). The executable imports `VCRUNTIME140.dll`; if it is missing, use the [official Microsoft x64 Visual C++ Redistributable](https://learn.microsoft.com/en-us/cpp/windows/latest-supported-vc-redist/).

In PowerShell, adjust the downloaded ZIP paths if needed. Use new extraction folders and keep the bundle layout intact:

```powershell
$DemoZip = "$HOME\Downloads\a64-runtime-wave37-windows-x64-demo.zip"
$SettingsZip = "$HOME\Downloads\settings-summary-agp-apk.zip"
$Demo = "$HOME\Downloads\A64 demo"
$Settings = "$HOME\Downloads\A64 Settings"
if ((Get-FileHash -LiteralPath $DemoZip -Algorithm SHA256).Hash -ne 'efa3c3264e27dcf3dcaa54956aa80e0aabb131022a47628a4fdce9cf3bc4fb1f') { throw 'Demo ZIP hash mismatch' }
Expand-Archive -LiteralPath $DemoZip -DestinationPath $Demo
Expand-Archive -LiteralPath $SettingsZip -DestinationPath $Settings
$Apk = Join-Path $Settings 'settings-summary.apk'
if ((Get-Item -LiteralPath $Apk).Length -ne 10359 -or (Get-FileHash -LiteralPath $Apk -Algorithm SHA256).Hash -ne '0aaed041ef79486c8eb000faa1540dcb685ac2dc7012af878cbc4190ec415dd9') { throw 'Settings APK size or hash mismatch' }
py -3 -m tkinter   # Confirm Tk opens, then close its test window.
py -3 -B "$Demo\runtime_frontend\window.py" --settings-apk "$Apk"
```

Select **Settings / Summary**, then **Mở phiên** (Open session). If a download has expired, request the same pinned bytes rather than substituting a different APK. This is a CI demo, not a GitHub Release.
