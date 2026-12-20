# Signed loopback bytecode controls, no socket execution

Two owned APKs hold the same javac/D8 bytecode for `com.example.netfixture.NetworkProbe.exchange()I`, a public static method declaring `throws IOException`. Its ordinary Java source describes a `Socket("127.0.0.1", 4242)`, `OutputStream.write(37)`, `InputStream.read()`, `Socket.close()`, and return of the read result. The DEX frame has three registers, zero input words, three output words, and 30 code units (14 instructions), no try/catch block, plus a normal DEX `Throws` annotation on the method. This method is **not executed** by any script here. There is no server, JVM socket run, or real OS guest networking in this fixture.

| APK | `android.permission.INTERNET` |
| --- | --- |
| `loopback-permitted.apk` | one direct `<uses-permission android:name="android.permission.INTERNET"/>` child |
| `loopback-no-permission.apk` | no declaration |

Both binary string pools deliberately contain the spelling, so a raw string search must not be mistaken for a permission check. The parsed manifests are identical once the direct permission child is removed. Both APKs use the same fresh ephemeral test certificate, package `com.example.netfixture`, version 42, SDK 24/28, and exact standalone `classes.dex`. They have no launcher, resources, native code, accounts or services. Signing uses official Google apksig: v2 only, RSA‑2048, `0x0103`, checked on API 24–27. Public signer and payload hashes are in `provenance.json`; no private key or JAR is included.

## Compile and verify without running the probe

Use Python 3.8+, a local JDK and the same existing pinned D8 and Google apksig jars used in neighboring fixtures. The scripts install and download nothing. Fresh signing intentionally changes the certificate; DEX compilation and manifest generation are reproducible.

```powershell
python fixtures/signed_loopback/build_fixture.py --jdk 'C:\path\to\jdk' --apksig 'C:\temp\apksig-8.3.2.jar' --d8 'C:\temp\r8lib.jar' --verify-only
python fixtures/signed_loopback/build_fixture.py --jdk 'C:\path\to\jdk' --apksig 'C:\temp\apksig-8.3.2.jar' --d8 'C:\temp\r8lib.jar' --out "$env:TEMP\owned-signed-loopback-new"
python fixtures/signed_loopback/verify.py
```

`verify.py` uses Androguard 3.3.5 and checks the exact DEX method references, instructions/operand constants, declared exception metadata, archive bytes and structured permission difference. These fixtures are designed for a deliberately simulated local stream/permission test, not a real networking or Android device installation test.
