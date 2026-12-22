# Garden Tally: signed two-screen JNI baseline

This independent, owned Android SDK fixture has no app dependencies, network or permissions. A first Activity counts beans and peas. A second Activity takes the two counts from its Intent and invokes the packaged ARM64 JNI method `HarvestActivity.estimate(int,int):long`. The [independent oracle](ORACLE.txt) is 35 pods for (2,3), Back retaining (2,3), 42 after one more bean, and 0 after a cold launch. These are expected values, not observed Garden Tally frames.

## Frozen original

[Hosted Windows build and baseline](https://github.com/baobao1044/a64_runtime/actions/runs/50995929153), driver `68b9823fb58cb6cd201359947224ad93fad2d862`. Official preinstalled Android API 35/Build Tools 35.0.0/JDK 17, NDK 27.3.13750724 and SDK CMake 3.30.5 ran ordinary AGP 8.6.1/Gradle 8.7 `:app:assembleDebug`. Alignment, APK v2 signing and member CRCs verified. The workflow did not install SDK components or accept licenses. The disposable debug private key was not published.

- [Garden Tally APK and build provenance](https://github.com/baobao1044/a64_runtime/actions/runs/50995929153/artifacts/17521135330). Extract `garden-tally.apk` (28,198 bytes): SHA-256 `318c1676de905f9330d3c27368bef230c40b6601dff1a34a8a484d0caf8de0f6`. The enclosing Actions ZIP is 11,694 bytes with SHA-256 `3a356ab57e138313a544c2b21371fb4b2a7ed959b40239013cd07fb69a0d14be`; scheduled expiry 2027-01-21 07:02:52 UTC.
- `lib/arm64-v8a/libgardentally.so` (4,096 bytes): SHA-256 `b098bf30d3bb4f3f1601b6486907f320f8f98bdf858663bc876749c022b5b3b4`. NDK LLVM verifies the defined JNI export; its compiled body takes the two integers in W2/W3 and returns the result in X0. This is static evidence, not guest execution.

## Exact unchanged Windows runtime result

[Windows proof](https://github.com/baobao1044/a64_runtime/actions/runs/50995929153/artifacts/17519509122). The separate job downloaded the frozen artifact before starting the public Wave 54 worker, `cc5757580b562af9785b82ac7fd7a0374420b680` (locked Release x64, Rust 1.100.1). APK SHA matched before and after. To reproduce the boot attempt on that worker:

```powershell
$apk = 'C:\path to frozen artifact\garden-tally.apk'
$pin = '318c1676de905f9330d3c27368bef230c40b6601dff1a34a8a484d0caf8de0f6'
if ((Get-FileHash -Algorithm SHA256 -LiteralPath $apk).Hash.ToLowerInvariant() -cne $pin) { throw 'Wrong APK' }
.\target\release\a64_runtime.exe apk-portable-input-verified $apk $pin
```

Observed first stop: `portable text link: Dex(DexError("unsupported portable DEX type"))` with exit 1, no stdout response and no frame. Garden Tally JNI, navigation, counts and cold reset were not reached. The original signed Settings control passed the same worker's headless protocol: 0→1→2→Summary 2→Back/2→3→Summary 3, with stale-action rejection and cold 0. No Android device or visible Windows GUI was run. Neither runtime nor the original signed Settings APK was changed.

Read-only attribution from the original bytes: all three `classes.dex` descriptors pass the type scan. In `classes2.dex`, the first `type_id` (#0) is `F` (float), used by method reference #18, `android.widget.TextView.setTextSize(float):void`. Wave 54 scans descriptors in ordinal order before validating prototypes. It also does not admit the later `J` (long) and `Z` (boolean) descriptors in that table; those were not subsequent runtime measurements. Rebuilding with another disposable debug signer is not a replay of this pinned APK.
