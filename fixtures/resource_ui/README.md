# Resource-backed TextView controls

Two owned, offline-built launcher APKs demonstrate a resource ID used by
actual javac/D8 bytecode, distinct from the manifest label:

| APK | TextView `setText(int)` ID | Expected default text |
| --- | --- | --- |
| `resource-ui-A.apk` | `0x7f010001` | Café 42 ☀ |
| `resource-ui-B.apk` | `0x7f010001` | Chào 99 ☂ |

Both declare exported `com.example.resourceui.MainActivity` (MAIN + LAUNCHER,
versionCode 42, minSdk 24, targetSdk 28). The binary manifest's application
label is the different, stable ID `0x7f010000` (`Ignore this independent entry`)
in both APKs. A reader that uses the manifest label instead of the ID supplied
by the guest would get the same wrong value for both controls.

The binary manifest and `classes.dex` are byte-identical across A/B. Only the
`resources.arsc` payload changes. The source resources are the adjacent owned
`arsc_label/src/{A,B}/values/strings.xml`; AAPT2 links them under this fixture's
package and emits `R.java` with stable IDs. javac inlines the generated
`R.string.title` constant. The sole D8 input is the compiled Activity class;
no Android stubs, native code, network permission, Android image, or Google
services ship in the archive. The ZIP has only the AAPT2 binary manifest, the
unmodified D8 DEX, and the stored, 4-byte-aligned AAPT2 resource table.

`classes-dex.txt` records the instruction words, register allocation and full
method descriptors decoded from the DEX, including the full-width `const`,
`TextView.setText(I)V` and the inherited `MainActivity.setContentView(View)V`.
`dump-*-resources.txt` and `dump-*-xmltree.txt` come from official AAPT2
against the finished unsigned APKs. `provenance.json` records source-tool pins,
SHA-256 hashes of archives and payloads, and the expected UTF-8 values.
These are static and packaging checks, not proof of installation or UI
rendering on Android or in this project's runtime.

## Reproduce on Windows, offline

Supply existing local copies of the pinned AAPT2 + API 34 `android.jar`
(see the adjacent `arsc_label` recipe), D8 8.3.37 `r8lib.jar`, and
Temurin JDK 25.0.5. The script requires an existing output directory and does
not download or install tools.

```powershell
python -B fixtures/resource_ui/build_fixture.py --jdk 'C:\path\to\jdk' --d8 'C:\path\to\r8lib.jar' --aapt2 'C:\path\to\aapt2.exe' --android-jar 'C:\path\to\android.jar' --out 'C:\existing\output' --compare fixtures/resource_ui
```

Each unsigned APK is independently rebuilt twice and must be byte-identical
both times. With `--compare`, they must also match the committed unsigned
archives. D8 targets API 21 to produce DEX 035; the manifest still requires
API 24, and the fixture does not use newer instructions.

Optionally pass the pinned `--apksig 'C:\path\to\apksig-8.3.2.jar'` to also
emit the two `resource-ui-*-v2.apk` copies. They use the same ephemeral,
fixture-only RSA-2048 certificate, verified independently by Google apksig
on API 24–27 with no warnings. No private key is included or reused. Rebuilding
the signed copies intentionally changes the certificate and whole-APK hashes,
but leaves the ZIP member payloads unchanged.
