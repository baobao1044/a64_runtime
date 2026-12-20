# Signed split asset fixtures

Three source-owned v2-signed ZIP archives share the package `com.example.assetsplit`, `android:versionCode=42`, and the same ephemeral RSA‑2048 certificate. Each carries one small raw UTF‑8 asset (no trailing newline):

| APK | Declared split | Entry | ZIP method | Payload |
| --- | --- | --- | --- | --- |
| `base.apk` | none | `assets/base.txt` | stored (0) | `Hello from verified base` |
| `feature-A.apk` | `feature_assets` | `assets/hello.txt` | deflate (8) | `Hello from verified split A` |
| `feature-B.apk` | `feature_assets` | `assets/hello.txt` | deflate (8) | `Hello from verified split B` |

Use one feature alternative at a time with the **same** base APK. The split manifests are identical; only the small asset payload changes, plus ZIP and signature fields derived from that payload. There is no `resources.arsc`, DEX, native code, app lifecycle, or Android installation claim. These files test raw `assets/` reads, not resource-ID resolution.

## Regenerate or verify

Python 3.8+, a JDK and an existing official [Google apksig 8.3.2 JAR](https://dl.google.com/dl/android/maven2/com/android/tools/build/apksig/8.3.2/apksig-8.3.2.jar) are required. The shared checker pins the official checksums and tests all three signatures with Google ApkVerifier (API 24–27; v2-only algorithm `0x0103`). No installation/download is performed by the script. Fresh builds make a new test certificate; the signing key, keystore and JAR are not bundled. `provenance.json` holds exact APK/asset SHA‑256 and the common public DER certificate fingerprint.

```powershell
python fixtures/signed_asset_splits/build_fixture.py --jdk 'C:\path\to\jdk' --apksig 'C:\temp\apksig-8.3.2.jar' --verify-only
python fixtures/signed_asset_splits/build_fixture.py --jdk 'C:\path\to\jdk' --apksig 'C:\temp\apksig-8.3.2.jar' --out "$env:TEMP\owned-signed-assets-new"
python fixtures/signed_asset_splits/verify.py
```

The separate verifier uses Androguard 3.3.5 to decode the manifest and validates each stored or deflated asset directly from its local ZIP record, checking length, CRC, bytes and SHA‑256. The verifier does not invoke the project's asset lookup or fake an app reading the bytes.
