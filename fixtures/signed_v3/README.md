# Genuine v3 and v2+v3 signed APK controls

Both APKs are built from the same owned `fixtures/standard/standard-smoke.apk` manifest and genuine D8 payload. They use a single ephemeral RSA‑2048 test certificate. The official Google apksig 8.3.2 builder enables v3 only on `v3-only.apk` (signer input min SDK 28) and v2+v3 on `v2-v3.apk` (signer input min SDK 24), with v1, v4, verity, and rotation disabled. This is a signature fixture, not an app or device installation test.

The actual v3 block `0xf05368c0` in **both** files encodes matching inner and outer SDK bounds **24–2147483647**, despite the different builder input values. Both use `0x0103` for RSA PKCS#1 v1.5 SHA‑256, 256-byte signatures, and no v3 signed attributes or rotation data. The second APK also has a genuine v2 block `0x7109871a` with signed stripping-protection attribute `0xbeeff00d` containing v3 scheme ID `3` (`03000000` LE). The companion v2 signed-data record has the known trailing empty element emitted by apksig 8.3.2; the v3 signed-data records do not.

| Range passed to ApkVerifier 8.3.2 | `v3-only.apk` | `v2-v3.apk` |
| --- | --- | --- |
| 24–27 | accepted; reports v3 | accepted; reports v2+v3 |
| 24–34 | not used as a positive v3-only device range | accepted; reports v2+v3 |
| 28–34 | accepted; reports v3 | accepted; reports v3 |

These are outputs from the pinned Java verification library, not assertions of Android compatibility. The range 24–27 outputs above are especially easy to misread: [AOSP's v3 specification](https://source.android.com/docs/security/features/apksigning/v3#verification) states that actual platforms before Android 9 ignore v3 and use a supported older scheme instead. The library's reported checks and the signer record's encoded range do not change that platform rule.

## Verify or regenerate

Use a local JDK, Python 3.8+ and the same pinned [official Google apksig JAR](https://dl.google.com/dl/android/maven2/com/android/tools/build/apksig/8.3.2/apksig-8.3.2.jar) as the existing signed fixtures. There is no bundled signing dependency or private key. Fresh builds have new public signer fingerprints/signed APK hashes. `provenance.json` records official range-specific results and public certificate/SPKI and archive hashes.

```powershell
python fixtures/signed_v3/build_fixture.py --jdk 'C:\path\to\jdk' --apksig 'C:\temp\apksig-8.3.2.jar' --verify-only
python fixtures/signed_v3/build_fixture.py --jdk 'C:\path\to\jdk' --apksig 'C:\temp\apksig-8.3.2.jar' --out "$env:TEMP\owned-v3-new"
python fixtures/signed_v3/verify.py
```

The independent Python check verifies the actual RSA signatures over their original signed data using `cryptography`, matches the certificate to the embedded SPKI, and recomputes the APK content digest according to the [v2/v3 chunking format](https://source.android.com/docs/security/features/apksigning/v2#integrity-protected-contents). No DEX code, Android device or app is run by these checks.
