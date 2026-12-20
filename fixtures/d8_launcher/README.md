# Launcher compiled from Java with D8

Two source-owned, unsigned APKs exercise Android-shaped lifecycle bytecode without editing the compiler output. Both declare exported `com.example.d8launcher.MainActivity` with `MAIN` and `LAUNCHER` in the binary manifest, SDK min 21/target 28, no permissions. `onCreate` calls `super`, constructs a `TextView`, assigns its label, and attaches it as the content view. The control changes only the source string literal.

| APK | JVM oracle |
| --- | --- |
| `d8-launcher.apk` | `Hello from D8` |
| `d8-launcher-control.apk` | `D8 control text differs` |

Temurin javac and Google D8 8.3.37 run in temporary directories. `stubs/` are a minimal compile-time API and test double for the JVM oracle; `src/Oracle.java` is the JVM test driver. Neither is included as a D8 input or present in the APK. Only the D8-emitted `classes.dex` and binary `AndroidManifest.xml` are packaged. No SDK, GMS, Android image or third-party APK is needed. This does not establish that an unsigned package installs or runs on a stock Android device.

## Rebuild and verify

Use Python 3.8+, a JDK with `javac --release 8`, and an existing copy of Google's official [pinned D8 jar](https://storage.googleapis.com/r8-releases/raw/8.3.37/r8lib.jar). The build enforces its SHA-256 and does not download or install anything. The AXML is generated via the existing `fixtures/launcher` writer (the legacy DEX writer is not used).

```powershell
python fixtures/d8_launcher/build_fixture.py --jdk 'C:\path\to\jdk' --d8 'C:\path\to\r8lib.jar' --out "$env:TEMP\d8-launcher-check" --compare fixtures/d8_launcher
python fixtures/d8_launcher/verify.py
```

The rebuild checks the JVM behavior, DEX035 checksums, DEX class count and exact stored DEX output; `--compare` checks that each rebuilt APK matches the checked-in bytes. `provenance.json` records the compiler versions, hashes and JVM results. `verify.py` uses independently installed Androguard 3.3.5 to decode the manifest, verify the Activity and both method signatures, and compare every instruction with the expected output. Pass `--runtime target/release/a64_runtime.exe` to additionally run the Rust CLI and verify both output SVGs contain the respective guest strings (requires runtime support for the D8 output below).

### D8-specific differences from the handcrafted TextView fixture

The constructor has 1 register/1 input/1 output and 4 DEX code units (`invoke-direct Activity.<init>` then `return-void`). `onCreate(Bundle)` is public and uses 3 registers with 2 inputs/2 outputs, 17 DEX code units:

```text
invoke-super  {v1, v2}, Activity.onCreate(Bundle)
new-instance  v2, TextView
invoke-direct {v2, v1}, TextView.<init>(Context)
const-string  v0, "Hello from D8"
invoke-virtual {v2, v0}, TextView.setText(CharSequence)
invoke-virtual {v1, v2}, MainActivity.setContentView(View)
return-void
```

In particular D8 reuses the old `Bundle` register for `TextView`, and the symbolic owner of the inherited `setContentView` reference is `MainActivity`, not `Activity`. The control uses exactly the same instruction sequence with a different string at the same literal index.
