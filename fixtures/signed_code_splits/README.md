# Signed code split fixture

Three synthetic, **v2-only** signed APKs use exact javac/D8 output from `fixtures/cross-dex`. Each archive contains one binary manifest and one root `classes.dex`. They exercise signed package-local resolution across **two separate APK files**, not a multidex ZIP, and have no Android Activity, resources, native code, or platform services.

| APK | Manifest `split` | Class defined in its `classes.dex` |
| --- | --- | --- |
| `base.apk` | absent | `Lcom/example/cross/Entry;`, whose `answer()I` calls `Helper.value()I` |
| `feature-42.apk` | `feature_extra` | `Lcom/example/cross/Helper;`, whose `value()I` returns 42 |
| `feature-99.apk` | `feature_extra` | same class and method, returning 99 |

Package `com.example.cross`, `android:versionCode=42`, and the verified RSA‑2048 DER signer are common. Use exactly one feature alternative with the same `base.apk`; combining both would duplicate the split. The two feature manifests are byte-identical. Only the provider DEX payload changes, which necessarily also changes the signed APK digest. The call-site method ID is local to the base DEX (2); the provider definition uses its own DEX-local ID (1). The original Java/JVM oracle and D8 provenance are recorded in `fixtures/cross-dex`.

## Rebuild and check

Requires Python 3.8+, a JDK, and existing official [Google apksig 8.3.2](https://dl.google.com/dl/android/maven2/com/android/tools/build/apksig/8.3.2/apksig-8.3.2.jar). The script checks the same pinned official checksums and uses the same ApkSigner/ApkVerifier wrapper as `fixtures/signed_splits`. It never installs or downloads tools. Regenerating uses a fresh ephemeral test key, so signed APK hashes change even though the D8 streams and manifests remain reproducible. Neither the key nor the library JAR is included.

```powershell
python fixtures/signed_code_splits/build_fixture.py --jdk 'C:\path\to\jdk' --apksig 'C:\temp\apksig-8.3.2.jar' --verify-only
python fixtures/signed_code_splits/build_fixture.py --jdk 'C:\path\to\jdk' --apksig 'C:\temp\apksig-8.3.2.jar' --out "$env:TEMP\owned-code-splits-new"
python fixtures/signed_code_splits/verify.py --runtime target/release/a64_runtime.exe
```

`--verify-only` checks the archived signatures (API 24–27), public DER SHA‑256, signing algorithm `0x0103`, exact payload and provenance. `verify.py` additionally uses Androguard 3.3.5 to independently decode split identities, class ownership, and caller/provider signatures and instruction bodies. The optional CLI check runs standalone provider arithmetic; cross-APK dispatch requires the runtime's signed-set entry point. These are fixtures, not a claim of installation or normal execution on Android.
