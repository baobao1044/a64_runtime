# Signed D8 Activity preview driven by an ARM JNI fixture

`ui-jni-42.apk` and `ui-jni-99.apk` are source-owned, v2-signed controls. Each declares exported `com.example.nativefixture.MainActivity` (`MAIN` + `LAUNCHER`, version 42, minSdk 24 and targetSdk 28). The sole DEX contains a real javac/D8 `MainActivity` and `Smoke`. The program builds a `TextView`, calls `Smoke.answer()` → `nativeAnswer(37)` and formats the result with `Integer.toString`, then sets the text and content view. There is no hard-coded success string or Android service call. Framework stub classes are only used for compilation and do not enter the APK.

The two APKs use the same binary manifest, DEX and existing AArch64 JNI `libconsumer.so`; only the existing native `libprovider.so` fixture changes, 42→99. The common ephemeral RSA‑2048 signer passes Google apksig verification (v2 only, API 24–27, algorithm `0x0103`). No private keys, framework classes, compiler JARs, application resources, or GMS are packaged. This is a synthetic runtime preview target, not an Android device install/run claim.

## Check and rebuild

Requires Python 3.8+, a JDK, the already available pinned D8 and Google apksig JARs, and the owned neighboring fixture assets. The scripts do not download or install tools. The standalone `classes.dex` is identical to both packaged copies. Fresh signing intentionally uses a new ephemeral fixture certificate, but the unsigned member bytes remain reproducible.

```powershell
python fixtures/signed_ui_jni/build_fixture.py --jdk 'C:\path\to\jdk' --apksig 'C:\temp\apksig-8.3.2.jar' --verify-only
python fixtures/signed_ui_jni/build_fixture.py --jdk 'C:\path\to\jdk' --apksig 'C:\temp\apksig-8.3.2.jar' --d8 'C:\temp\r8lib.jar' --out "$env:TEMP\owned-ui-jni-new"
python fixtures/signed_ui_jni/verify.py --runtime target/release/a64_runtime.exe
```

`verify.py` uses Androguard 3.3.5 to check the exact DEX and AXML. `onCreate` uses 3 registers, 2 input words, 2 output words and 23 code units. For the value path the genuine instructions are `invoke-static Smoke.answer`, `move-result v0`, `invoke-static Integer.toString`, `move-result-object v0`, then `TextView.setText(CharSequence)` followed by the inherited `MainActivity.setContentView(View)` symbolic reference. The optional Rust command verifies launcher metadata only; rendering requires the signed UI/native runtime path.
