# Split APK identity fixtures

Four unsigned, first-party ZIP archives. Each contains exactly one stored entry, a compiled binary `AndroidManifest.xml`, and no DEX, resources, native code or signing material. These are **metadata-only**: they test declared identities, not authenticity, installability or execution. Names do not participate in identity verification.

| Archive | Declared split | android:versionCode |
|---|---|---:|
| base.apk | absent | 42 |
| config.arm64_v8a.apk | config.arm64_v8a | 42 |
| config.en.apk | config.en | 42 |
| config.en.v43.apk | config.en | 43 |

Package: `com.example.splits`. Use the first three files for the positive case. For a version-mismatch test, **replace** `config.en.apk` with `config.en.v43.apk`; using both also introduces a duplicate split name.

Regenerate with `python -B fixtures/split/build_fixture.py`. From the project root run `python -B fixtures/split/verify.py` for byte-for-byte regeneration, pinned SHA-256, ZIP CRC and a compiled check against `src/manifest.rs::inspect_identity`. `python -B fixtures/split/verify.py --androguard` additionally decodes each archive using an independently installed Androguard. Both checks use the archive contents and do not infer metadata from filenames.
