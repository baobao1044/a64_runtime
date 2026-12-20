# Phase 7Q: cross-DEX Activity fixture

One owned, ordinary AAPT2 launcher package (`com.example.fieldmultidex`,
`.ReportScreen`) with two D8 compilation units. Both positive APKs carry
exactly the same units, in opposite order. Min SDK is 24, so the APK does not
bundle a special legacy multidex loader.

- **Activity unit:** defines `ReportScreen` and `TripleBranch`. The guest
  binds no Android API except its Activity superclass constructor and
  `onCreate(Bundle)`. `ReportScreen.onCreate` constructs a model, stores a
  TripleBranch in a Branch-typed field, adds 17 to the model's default int
  field, and invokes the virtual method declared on Branch. It stores the
  returned integer in the same Activity instance. `report()I` reads it.
- **Model unit:** defines `CounterBook` with the actual fields, `Branch`
  with the statically named virtual method, and `RoutingMath` with the helper.
  The selected override is `TripleBranch.score` on the Activity side; it
  invokes the helper on the model side after computing input times three.
  TripleBranch also invokes the other DEX's Branch constructor. The correct
  integer is `17*3+8 = 59`, from the actual field and call chain.

| APK | classes.dex | classes2.dex |
| --- | --- | --- |
| `portable-multidex-primary-v2.apk` | Activity | Model |
| `portable-multidex-secondary-v2.apk` | Model | Activity |
| `portable-multidex-duplicate-v2.apk` | Activity | Activity again |

The third archive intentionally has duplicated class definitions and no
model implementation. Its APK archive and signature are valid; its combined
class namespace is not a supported app. It is a negative parser/runtime
control and not an install target. Unsigned counterparts omit `-v2`.

The APK payloads were compiled offline. Each D8 invocation receives only
the selected program .class files, with the other unit's .class files in a
separate classpath-only JAR. Independent `activity-classes-dex.txt` and
`model-classes-dex.txt` list all definition owners, local IDs, resolved refs,
and raw DEX units. The compile checks prove that references are not duplicate
definitions. `provenance.json` records both DEX unit hashes, exact member maps,
unsigned and signed APK hashes, and independent v2-only Google apksig receipts
for all three archives (API 24–27, zero warnings). AAPT2 manifest oracle is in
`dump-xmltree.txt`; APK root members are AndroidManifest.xml, classes.dex,
classes2.dex, resources.arsc.

`jvm-oracle.txt` records ordinary OpenJDK execution against explicit test-only
Activity and Bundle stubs. The classfiles packaged in the APK were compiled
against the real cached Android SDK stubs first. The oracle stubs are not in
the APK; no Android device/framework was exercised. Independent JVM result:
before 0, after 59, repeated 59, untouched separate Activity 0.

## Offline reproduction (Windows)

Use an existing empty output directory and the cached tools from provenance.
Unsigned APKs reproduce byte-for-byte; fresh ephemeral signing changes the
certificate and signed APK hashes, not their payloads.

```powershell
py -3 -B fixtures/portable_multidex/build_fixture.py --jdk 'C:\path\to\jdk' --d8 'C:\path\to\r8lib.jar' --aapt2 'C:\path\to\aapt2.exe' --android-jar 'C:\path\to\android.jar' --apksig 'C:\path\to\apksig-8.3.2.jar' --out 'C:\existing\clean-output' --compare fixtures/portable_multidex
```
