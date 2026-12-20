# Phase 7P: owned instance fields and lifecycle fixtures

Two different first-party Android packages compiled with AAPT2 and D8. The
signed copies contain exactly the unchanged compiler payloads. They do not
contain credentials, third-party code, dependencies, or Android OS.

- **Alpha** (`com.example.fieldalpha.Entry.run(I)I`) creates two distinct
  `ChildValue` objects. `BaseValue.amount:I` and
  `ChildValue.amount:I` are distinct field declarations of the same name.
  Through the two base-typed aliases, it writes `x + 5` and `x - 2` to the
  separate base slots. It writes and increments the first child slot only.
  The return expression reads all four fields with distinct weights;
  the second child slot must still be its Java default zero. The expected
  result is `25*x + 6` using signed Java int wraparound.
- **Activity** (actual AAPT2 launcher `.LedgerScreen`, package
  `com.example.fieldlifecycle`) extends Android Activity. Its constructor
  calls `super()`, and its `onCreate(Bundle)` calls `super.onCreate(saved)`
  before allocating one Book. The Book's field `operation:Factor` receives an
  instance of the concrete subclass Boost. A branch reads the default
  `Book.quantity:I` (zero) and sets it to 9 (or -2 on the other path).
  Through the field's declared type, the guest invokes `Factor.calculate(I)I`,
  which dispatches to the Boost override `2*x + 3`. The Activity writes
  the result to its private `output:I`; public `report()I` reads it. The
  expected transition is report 0 on a new Activity, report 21 after a
  modeled launch of that same receiver, and report 0 on a separate freshly
  constructed Activity.

The guest classes have no static fields, initializers, exception handlers,
or I/O. This adds actual guest-state lifecycle behavior, not UI rendering,
Android framework compatibility, or Android app installation.

## Evidence

- `portable-fields-{alpha,activity}.apk`: independent reproducible unsigned
  builds, compared byte-for-byte.
- `portable-fields-{alpha,activity}-v2.apk`: same payloads, RSA-2048 v2-only
  test signatures, independent Google apksig verification on API 24–27
  with zero warnings. No private key shipped.
- `{alpha,activity}-dump-xmltree.txt`: AAPT2 manifest metadata. Only Activity
  declares a launcher.
- `{alpha,activity}-classes-dex.txt`: exact DEX instruction units, addresses,
  ABI counts and resolved field, type and method references.
- `jvm-oracle.txt`: independent execution on OpenJDK of seven pure-Java
  cases plus the explicit lifecycle sequence using the tiny test-only
  Activity and Bundle stubs in `oracle/`. The fixture Activity was compiled
  against the cached SDK android.jar. The oracle stubs are not present in
  either APK and the oracle is **not Android execution**.
- `provenance.json`: tool hashes and versions; APK and payload hashes;
  independent signature verification receipts.

## Offline reproduction on Windows

Use an existing empty output directory and the cached pinned tools in
provenance. Fresh signing produces a different ephemeral certificate/hash;
unsigned builds and signed payload bytes stay unchanged.

```powershell
py -3 -B fixtures/portable_fields/build_fixture.py --jdk 'C:\path\to\jdk' --d8 'C:\path\to\r8lib.jar' --aapt2 'C:\path\to\aapt2.exe' --android-jar 'C:\path\to\android.jar' --apksig 'C:\path\to\apksig-8.3.2.jar' --out 'C:\existing\clean-output' --compare fixtures/portable_fields
```
