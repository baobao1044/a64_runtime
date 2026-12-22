# Verified project checkpoint

## Current source and evidence

- **Runtime:** public Wave 54, [`cc5757580b562af9785b82ac7fd7a0374420b680`](https://github.com/baobao1044/a64_runtime/commit/cc5757580b562af9785b82ac7fd7a0374420b680). The separate [Wave 55 test driver](https://github.com/baobao1044/a64_runtime/commit/7980a28cd045ecd7a405f8c06f17dde7ee495012) checked out that exact runtime. [All three jobs passed](https://github.com/baobao1044/a64_runtime/actions/runs/50993203763). No Wave 54 demo ZIP was published.
- **Locked Release library:** [Windows x64](https://github.com/baobao1044/a64_runtime/actions/runs/50993203763/artifacts/17520340098) 674 passed, 0 failed, 16 ignored; [Linux x64](https://github.com/baobao1044/a64_runtime/actions/runs/50993203763/artifacts/17519274280) 644 passed, 0 failed, 39 ignored. Both receipts list exact skip reasons. The shared 16 require opt-in compiled or pinned fixtures; Linux has 23 additional Windows CNG-dependent cases. Separately executed fixtures are not counted as library passes.
- **Original signed Settings and JNI:** [Windows receipt](https://github.com/baobao1044/a64_runtime/actions/runs/50993203763/artifacts/17519601287). The real worker and withdrawn Tk verified Settings 0 → 2, Summary 2, Back to 2, Summary 3, stale input rejection, and cold reset to 0. Two positive owned signed JNI controls also passed. No visible desktop, Android device, or Android emulator reference was verified in this checkpoint.

Other receipts: [combined ELF TLS and pthread key TSD](https://github.com/baobao1044/a64_runtime/actions/runs/50983958244), [original pthread_once replay](https://github.com/baobao1044/a64_runtime/actions/runs/50986452704), [signed/unsigned extended ADD](https://github.com/baobao1044/a64_runtime/actions/runs/50988113867), and [direct Bionic dup plus routed control](https://github.com/baobao1044/a64_runtime/actions/runs/50991869484). Current Windows and Linux artifacts also contain exact-current software EGL/GLES pixel and typed-state receipts. These cover software rendering, cooperative guest pthreads, Windows native translation and Linux reference interpretation. They do not establish ANGLE, host-thread parallelism, a general Android runtime, or vendor APK compatibility.

## Try the older Windows demo

The runnable package is **Wave 37**, source [`855f1635e6dfe4f0f1d2b6f3bde434d68b85e232`](https://github.com/baobao1044/a64_runtime/commit/855f1635e6dfe4f0f1d2b6f3bde434d68b85e232), not the Wave 54 runtime above.

| Download | Check this exact file | Actions expiry (UTC) |
| --- | --- | --- |
| [Windows x64 demo ZIP](https://github.com/baobao1044/a64_runtime/actions/runs/50969458599/artifacts/17509432944) | Raw ZIP, **1,271,727 bytes**, SHA-256 `efa3c3264e27dcf3dcaa54956aa80e0aabb131022a47628a4fdce9cf3bc4fb1f` | 2027-01-21 04:10:45 |
| [Original signed Settings artifact](https://github.com/baobao1044/a64_runtime/actions/runs/50858470631/artifacts/17462832469) | Extract **`settings-summary.apk`**, **10,359 bytes**, SHA-256 `0aaed041ef79486c8eb000faa1540dcb685ac2dc7012af878cbc4190ec415dd9` | 2027-01-20 17:31:13 |

The bundle needs Windows x64 and 64-bit Python with Tkinter, with no pip packages. CI re-downloaded the ZIP and ran it with [Python 3.15.3 / Tk 9.0.5](https://github.com/baobao1044/a64_runtime/actions/runs/50969458599/artifacts/17510406043) and [Python 3.10.11 / Tk 8.6.12](https://github.com/baobao1044/a64_runtime/actions/runs/50969458599/artifacts/17508634679) as a legacy compatibility check only. If Windows reports a missing Microsoft runtime DLL, use [Microsoft's official x64 Visual C++ Redistributable](https://learn.microsoft.com/en-us/cpp/windows/latest-supported-vc-redist). No APK, CRT DLL, or Python runtime is bundled.

From PowerShell, adjust the two ZIP paths if your browser saved different names. Use new extraction folders and keep the directory layout:

```powershell
$DemoZip = "$HOME\Downloads\a64-runtime-wave37-windows-x64-demo.zip"
$SettingsZip = "$HOME\Downloads\settings-summary-agp-apk.zip"
$Demo = "$HOME\Downloads\A64 demo"
$Settings = "$HOME\Downloads\A64 Settings"
if ((Get-FileHash -LiteralPath $DemoZip -Algorithm SHA256).Hash -ne 'efa3c3264e27dcf3dcaa54956aa80e0aabb131022a47628a4fdce9cf3bc4fb1f') { throw 'Demo ZIP hash mismatch' }
Expand-Archive -LiteralPath $DemoZip -DestinationPath $Demo
Expand-Archive -LiteralPath $SettingsZip -DestinationPath $Settings
$Apk = Join-Path $Settings 'settings-summary.apk'
if ((Get-Item -LiteralPath $Apk).Length -ne 10359 -or (Get-FileHash -LiteralPath $Apk -Algorithm SHA256).Hash -ne '0aaed041ef79486c8eb000faa1540dcb685ac2dc7012af878cbc4190ec415dd9') { throw 'Settings APK hash or size mismatch' }
py -3 -m tkinter
py -3 -B "$Demo\runtime_frontend\window.py" --settings-apk "$Apk"
```

Select **Settings / Summary** and **Mở phiên**. If an artifact expires, ask the repository owner for the same pinned bytes rather than substituting another APK. This is a CI demo for Settings only, not a GitHub release.

## Pocket Rally boundary and next test

The [last published Wave 37 result for the original Pocket Rally APK](https://github.com/baobao1044/a64_runtime/actions/runs/50966652162/artifacts/17508738303) had exit 1 and no frame; it stopped at the [`ScoreActivity$1.<init>(ScoreActivity,int):void` constructor](OWNED-POCKET-RALLY-PRIVATE-RENDER.md) with `unsupported portable owned object-plus-int void prototype`. Wave 38 was not published. Wave 55 did not qualify Pocket Rally on Wave 54.

**Proposed next test:** Freeze one new owned SDK APK that combines two-screen navigation and a real JNI-calculated summary. Drive two distinct input counts, validate the displayed native results against an independent oracle, and check Back/cold state. Run the unchanged fixture on Wave 54 first and report the first actual blocker if it does not complete.
