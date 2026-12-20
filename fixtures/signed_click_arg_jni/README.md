# Same-APK Button clicks pass changing JNI arguments

One owned APK, `click-arg-jni.apk`, contains the actual javac/D8 `com.example.clickfixture.MainActivity` and `com.example.nativefixture.Smoke`, an exported Button launcher, and a single fixed pair of bundled ARM64 libraries. No APK, provider, or signer swap takes place between the intended clicks.

Matching clicks execute `count++; button.setText(Integer.toString(Smoke.answer(count)));`; wrong views return immediately. In the actual DEX, `onClick` has 3 registers/2 input words/2 output words and 23 code units. `iget` reads the count into `v2` at PC 5, `add-int/lit8 +1` changes it at 7, `iput` stores the same register at 9, and `invoke-static {v2}` passes it into `Smoke.answer(I)I` at 11. This is not a literal argument. `Smoke.answer` directly forwards its incoming `v0` to `private static native int nativeAnswer(int)` and returns the value; the JVM-only test double is not packaged.

The ordinary LLVM AArch64 consumer/PLT is the exact prior owned JNI consumer. Its imported provider `guest_imported_u32` keeps the prior SONAME and ELF layout. Only its four-byte first instruction changes: actual RX code is `0x11001c40` (`add w0,w2,#7`) and `0xd65f03c0` (`ret`) at ELF VA `0x101fc`. Java integer arguments arrive after the two JNI references, in W2. The fixture includes standalone exact copies of `classes.dex` and `libprovider.so`.

The real JVM tested the exact compiled Activity bytes with an independently supplied Smoke double. Its event output was **0, 0, 8, 8, 9**, recording arguments **1 then 2** after correct clicks and no calls on wrong views. This is a host Java oracle, not JNI execution on the JVM. The separate optional Unicorn oracle maps the same owned ARM64 pair once per bias placement and invokes it twice with W2 set to 1 and 2; the expected returns are 8 and 9 through the normal 12-instruction BL/PLT/BR path. Actual signed Rust click-to-JNI integration is a separate gate.

## Verify or regenerate

```powershell
python fixtures/signed_click_arg_jni/build_fixture.py --jdk 'C:\path\to\jdk' --apksig 'C:\temp\apksig-8.3.2.jar' --d8 'C:\temp\r8lib.jar' --verify-only
python fixtures/signed_click_arg_jni/build_fixture.py --jdk 'C:\path\to\jdk' --apksig 'C:\temp\apksig-8.3.2.jar' --d8 'C:\temp\r8lib.jar' --out "$env:TEMP\owned-click-arg-jni-new"
python fixtures/signed_click_arg_jni/verify.py --unicorn
```

The build uses a local JDK/LLVM/LLD and pinned Google D8/apksig jars. There is no download, installation, network, services, or Android app launch. Official apksig verifies APK signature v2 (`0x0103`, RSA‑2048, API 24–27); each fresh build uses a distinct temporary test key, so signed archive bytes change while the member payloads remain reproducible. Public signer and payload hashes are in `provenance.json`. The independent `verify.py` uses Androguard, LLVM metadata and optional Unicorn; `disassembly.json` records the observed DEX PCs and ELF/Unicorn proof.
