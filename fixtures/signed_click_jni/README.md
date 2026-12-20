# Signed Button-to-JNI controls

The APKs use the same real javac/D8 `com.example.clickfixture.MainActivity` and existing JNI `com.example.nativefixture.Smoke` in one `classes.dex`. The exported launcher makes a Button with label `0`. On a matching view click only, it increments the private counter, calls actual native glue through `Smoke.answer()`, and sends `Integer.toString(nativeResult + count)` to the Button. The JNI declaration has no Java body (`private static native int nativeAnswer(int)`); its wrapper passes 37. The consumer and provider ELF bytes are the exact existing owned ARM64 fixture libraries.

| APK | Fixture signer | Native provider | Expected label sequence (valid clicks) |
| --- | --- | ---: | --- |
| `click-jni-42.apk` | A | 42 | 0 → 43 → 44 |
| `click-jni-99.apk` | A | 99 | 0 → 100 → 101 |
| `click-jni-wrong-signer.apk` | B | same bytes as 42 | Reject before using code/native libs under a signer-A policy |

Each archive is individually valid v2-signed (`0x0103`, RSA‑2048) as checked by Google apksig. The valid-but-foreign signer case differs from the 42 case only in signing bytes. The two same-signer positive payloads differ only in `libprovider.so`. `provenance.json` records exact archive hashes and both public signer DER SHA‑256 pins.

The JVM oracle uses the very same compiled Activity class passed to D8, but a separate JVM-only `Smoke` test double on its class path. It observed `0,0,43,43,44` and `0,0,100,100,101` with wrong-view clicks interleaved and asserted double-call counts `0,0,1,1,2`. This proves Activity logic against provider return values, **not actual native JNI execution on the JVM**. No JVM test double or framework stub is in the APK. The `onClick` DEX frame has 4 registers / 2 inputs / 2 outs, 26 code units. Its correct path branches from PC 2 to 5, calls `Smoke.answer` at 11, adds `count` at 17 and sets text at 22; mismatched views return at PC 4 before any callback. Constructor and `onCreate` instruction bytes are unchanged from the original Click fixture.

```powershell
python fixtures/signed_click_jni/build_fixture.py --jdk 'C:\path\to\jdk' --apksig 'C:\temp\apksig-8.3.2.jar' --d8 'C:\temp\r8lib.jar' --verify-only
python fixtures/signed_click_jni/build_fixture.py --jdk 'C:\path\to\jdk' --apksig 'C:\temp\apksig-8.3.2.jar' --d8 'C:\temp\r8lib.jar' --out "$env:TEMP\owned-click-jni-new"
python fixtures/signed_click_jni/verify.py
```

Builds use existing pinned compiler/signer JARs and ephemeral test keys, with no installation, network, GMS, or app launches. Fresh signer identities differ by design. `verify.py` independently decodes manifests and genuine D8 via Androguard 3.3.5; optional `--json` shows the actual IDs/PCs. Actual authenticated runtime execution and authorization of the signer is a separate integration test.
