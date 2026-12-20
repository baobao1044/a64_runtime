# Owned v2-signed split fixtures

These are synthetic, manifest-only ZIP archives derived from `fixtures/split`. They contain no DEX, native libraries, Android runtime, personal signing identity, or third-party APK. The three individual signatures were made and checked using **Google apksig 8.3.2** against Android API 24–27; this is not a device install or app launch test.

| APK | Manifest payload | Signer |
| --- | --- | --- |
| `base_A.apk` | `com.example.splits`, version 42, no split | Test A |
| `split_A.apk` | same package/version, `config.arm64_v8a` | Test A |
| `split_B.apk` | byte-identical manifest to `split_A.apk` | Test B |

Use `base_A.apk + split_A.apk` as the matching set; **replace** the split with `split_B.apk` to test signer mismatch without a package, version or split-name difference. Both signed split APKs are independently valid. `provenance.json` includes their distinct public certificate DER SHA‑256 fingerprints, APK hashes, and Google verifier results. No private key or keystore is included.

The signer emits v2 only, single RSA‑2048 signer, algorithm `0x0103` (RSA PKCS#1 v1.5 with SHA‑256), no verity, source stamp, v1/v3 entries, or v4 sidecar. The check independently inspects the signing block and matches its raw certificate fingerprint to Google ApkVerifier's verified certificate. The pinned signer emits a trailing empty length-prefixed element inside v2 `signed_data`; it is included in the bytes covered by the signature.

## Check or regenerate

Use Python 3.8+, a local JDK (`java`, `javac`, `keytool`) and the official [apksig 8.3.2 JAR](https://dl.google.com/dl/android/maven2/com/android/tools/build/apksig/8.3.2/apksig-8.3.2.jar). The JAR is not included; the generation run matched Google's official [SHA-256](https://dl.google.com/dl/android/maven2/com/android/tools/build/apksig/8.3.2/apksig-8.3.2.jar.sha256) and [SHA-1](https://dl.google.com/dl/android/maven2/com/android/tools/build/apksig/8.3.2/apksig-8.3.2.jar.sha1) before executing it. The script rechecks both pins without downloading or installing anything.

```powershell
python fixtures/signed_splits/build_fixture.py --jdk 'C:\path\to\jdk' --apksig 'C:\temp\apksig-8.3.2.jar' --verify-only
python fixtures/signed_splits/build_fixture.py --jdk 'C:\path\to\jdk' --apksig 'C:\temp\apksig-8.3.2.jar' --out "$env:TEMP\owned-signed-splits-new"
```

`--verify-only` needs no keys. A new build uses two fresh test keys and produces different signing fingerprints and signed bytes by design, while keeping each unsigned manifest payload byte-identical to its reference. Generated PKCS#12 files live only in an automatically removed temporary work directory. Existing output sets are not overwritten.
