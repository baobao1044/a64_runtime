# Phase 7O: pure DEX dispatch fixtures

Two different first-party Java programs compiled into independent DEX 035
APKs. Each APK has a regular package/version manifest, no launcher or Android
component, no declared permissions, and unchanged compiler-produced DEX.

- **Alpha:** `Lcom/example/portablealpha/Entry;->run(I)I` allocates a
  `Times` receiver for a negative input or a `Plus` receiver otherwise.
  At their control-flow join the same encoded `invoke-virtual` names the
  owner `Transform`, whose implementation is **not** the selected body.
  `Times.apply` invokes the guest static helper `Times.scale(I)I`, returning
  the input times three; `Plus.apply` returns input plus seven.
  `Entry.unsupported(I)I` is a deliberately external call to Java Math.abs.
  The OpenJDK oracle expects it to work on a JVM, not in the portable runtime.
- **Beta:** `Lcom/example/portablebeta/Launch;->evaluate(I)I` allocates
  `Tip` and invokes the virtual slot named on `Root`. `Tip` has no override,
  so guest lookup must walk to `Middle.score`. It selects a multiplier
  of 2 for input at least 3, −2 otherwise, then calls another class's
  static `Arithmetic.combine(II)I`, which returns input × multiplier + 11.
  This is a three-class constructor chain before the ordinary Object stub.

Arithmetic uses JVM signed 32-bit wraparound. Neither guest program has
fields, object-member access, class initializers, exception tables, Android
framework calls, I/O or login. The D8 output actually contains the branch
targets, allocations, constructor chains, virtual and static invokes above.

## Evidence

- `portable-{alpha,beta}.apk`: deterministic unsigned APKs, independently
  rebuilt and compared byte-for-byte.
- `portable-{alpha,beta}-v2.apk`: v2-only Google apksig verification through
  API 24–27, same members as unsigned, same ephemeral fixture-only RSA-2048
  signer for the two separate packages, zero warnings.
- `alpha-classes-dex.txt`, `beta-classes-dex.txt`: independent local
  disassembly of all guest methods with resolved descriptors and code units.
- `*-dump-xmltree.txt`, `provenance.json`: independent AAPT2 manifest dumps,
  artifact and member hashes, verifier/tool versions and signing evidence.
- `jvm-oracle.txt`: independently executed OpenJDK results from the ordinary
  classfiles for seven inputs (including signed overflow and Beta’s branch
  boundary). The separate `VerifyPortable.java` oracle class is not in either
  APK. DEX, signature, and JVM tests are not APK execution on Android or
  evidence of Chrome or Roblox compatibility.

## Offline Windows reproduction

From the project root, give the script an existing empty output directory and
the cached tools whose digests are recorded in provenance. A fresh test
certificate changes the signed artifacts' hashes but does not change the
unsigned APKs or the payloads.

```powershell
py -3 -B fixtures/portable_dex/build_fixture.py --jdk 'C:\path\to\jdk' --d8 'C:\path\to\r8lib.jar' --aapt2 'C:\path\to\aapt2.exe' --android-jar 'C:\path\to\android.jar' --apksig 'C:\path\to\apksig-8.3.2.jar' --out 'C:\existing\clean-output' --compare fixtures/portable_dex
```
