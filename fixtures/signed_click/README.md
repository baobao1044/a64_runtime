# Signed D8 Button click fixture

`signed-click.apk` is an owned test APK with one exported MAIN/LAUNCHER `com.example.clickfixture.MainActivity` (version 42, minSdk 24, targetSdk 28). The real javac/D8 class implements `View.OnClickListener`. It constructs an ordinary `Button`, sets label `0`, assigns itself as listener, and installs the button as the content view. `onClick` verifies reference identity with the installed Button, increments the private instance counter and passes `Integer.toString(count)` to `Button.setText`.

The independent JVM oracle drives the compiled class with small test doubles for the Android types. It uses the registered listener through `performClick()` on the recorded content button and calls the handler separately with a different view. The observed labels are **0, 0, 1, 1, 2** (initial, wrong, correct, wrong, correct). The test doubles and Oracle are compile/test-only; the signed APK contains only a binary manifest and the unmodified D8 output, also checked in as `classes.dex`. No Android resources, native code, permissions or GMS are bundled.

The observed D8 class owns `button` (field ID 0, type `Button`) and `count` (field ID 1, type `int`). Both methods use 3 registers with 2 input and 2 output words. `onCreate` is 22 code units and writes `button` via `iput-object` before registering the listener. `onClick` is 19 code units: the identity guard is `iget-object; if-eq; return-void` (the equal branch jumps from PC 2 to PC 5); only the matched path executes `iget; add-int/lit8; iput`, then formats and shows the count. This fixture models neither pause/resume nor a real device/desktop click.

## Verify or rebuild

Use Python 3.8+, an existing JDK and the same pinned Google D8 and apksig JARs used by the adjacent fixtures. Scripts do not download or install tools and never bundle a signer key. A fresh build uses a different ephemeral RSA-2048 test key; the DEX and manifest bytes remain reproducible. `provenance.json` holds pinned payload hashes and the public certificate DER SHA‑256. Official ApkVerifier is checked on API 24–27 (v2 only, `0x0103`).

```powershell
python fixtures/signed_click/build_fixture.py --jdk 'C:\path\to\jdk' --apksig 'C:\temp\apksig-8.3.2.jar' --d8 'C:\temp\r8lib.jar' --verify-only
python fixtures/signed_click/build_fixture.py --jdk 'C:\path\to\jdk' --apksig 'C:\temp\apksig-8.3.2.jar' --d8 'C:\temp\r8lib.jar' --out "$env:TEMP\owned-signed-click-new"
python fixtures/signed_click/verify.py --runtime target/release/a64_runtime.exe
```

The standalone Androguard 3.3.5 verifier checks AXML, class metadata and exact method instruction sequences. The optional Rust call resolves the launcher manifest only; executing the click sequence in the Rust runtime is its separate integration gate.
