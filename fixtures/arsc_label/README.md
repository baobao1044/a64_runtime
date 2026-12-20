# Two owned AAPT2 linked resource-label APKs

These unsigned, resource-only APKs were linked by Google's real AAPT2, not
assembled by the project reader. They contain no DEX, native code, Android
system image, Google services, or third-party app. They are not installed or
launched. The application labels use a reference, not a manifest text string.

| APK | Compiled binary android:label | AAPT2-resolved default string |
| --- | --- | --- |
| label-A.apk | TYPE_REFERENCE 0x7f010001 | Café 42 ☀ |
| label-B.apk | TYPE_REFERENCE 0x7f010001 | Chào 99 ☂ |

Both have package com.example.arscfixture, versionCode 42, and byte-identical
compiled manifests. The first string entry, a_decoy (0x7f010000), is the same
in both; the actual label is the second string entry, title. Only the resource
table changes between the variants. The ZIP-root resources.arsc is stored.
Its package uses ID 0x7f, a 288-byte package header, and a default-config type
with dense 32-bit offsets (flags 0), two entries, and a 64-byte configuration
record. These are the observed files, not promises across AAPT2 versions.

## Tool provenance

Build-only inputs from Google's official distributions, not bundled here:

- AAPT2 2.19-10880808 (Windows Maven artifact 8.3.2-10880808), [official JAR](https://dl.google.com/dl/android/maven2/com/android/tools/build/aapt2/8.3.2-10880808/aapt2-8.3.2-10880808-windows.jar).
  The archive's SHA-256 matched the [Google-published digest](https://dl.google.com/dl/android/maven2/com/android/tools/build/aapt2/8.3.2-10880808/aapt2-8.3.2-10880808-windows.jar.sha256):
  accc1e00e028708576dd207ffce67425d55779db3b824918d70302b2a2a3664b.
- Android SDK Platform 34 ext7 revision 3, [official SDK platform ZIP](https://dl.google.com/android/repository/platform-34-ext7_r03.zip).
  Its 63,180,081 bytes and publisher SHA-1
  1f2e9478d6a7601425ceaa553311dc43191f103d matched the entry in
  [Google's official SDK repository XML](https://dl.google.com/android/repository/repository2-1.xml).
  Only android-34/android.jar was extracted, no emulator system image.

Use Windows Python 3.10+ and the checked aapt2.exe and android.jar extracted
out of those archives. The following script pins both extracted file hashes
and never downloads, installs or signs anything. Supply an existing output
directory:

~~~powershell
python -B fixtures/arsc_label/build_fixture.py --aapt2 'C:/temp/tools/aapt2.exe' --android-jar 'C:/temp/tools/android.jar' --out 'C:/temp/arsc-label-out'
~~~

The recipe compiles the source values files, links both APKs with stable IDs,
builds each a second time and requires byte-for-byte equality on Windows.
It checks the raw binary manifest attribute and compares the ID and values to
AAPT2 dump xmltree and dump resources. The actual dumps and all payload hashes
are checked in next to the two APKs. There is no fallback to host XML or a
hardcoded Android runtime result. Whether the Rust runtime resolves the label
is a separate integration test.

The observed AAPT2 output uses one zero byte in the STORE entry's local ZIP
extra field for 4-byte alignment. The central extra field remains empty.
AAPT2 and Python zipfile read both APKs. The original runtime ZIP reader
rejected this padding at fixture handoff. Its resource-table extraction path
now allows only this narrow, aligned, all-zero local padding while preserving
central metadata, CRC and signed-prefix checks. The detached resources-A.arsc
and resources-B.arsc files are exact independent zipfile extracts for the
parser's isolated tests, never replacements for the runtime APK path.
