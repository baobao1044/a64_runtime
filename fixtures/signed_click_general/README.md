# Two real D8 click layouts with the same observed events

`click-general-A.apk` is freshly test-signed around the exact original Click fixture DEX. `click-general-B.apk` shares the same package `com.example.clickfixture`, exported `MainActivity` manifest and private instance fields `Button button` / `int count`. Both were compiled from ordinary Java using javac and D8 with the same compile-only Android stubs; no DEX editing or synthetic opcode fixture is used.

In A, an unequal view returns early. B uses a positive `if (clicked == target)` body, with `count += 2; count -= 1;` in Java. Google D8 folds those two arithmetic updates into one `add-int/lit8 +1` and one `iput`; it **does not** normalize the CFG to match A. The DEX `onClick` bodies are 19 and 18 code units respectively, both using 3 registers/2 inputs/2 outputs. A's `if-eq` at PC 2 targets PC 5 (mismatch returns at PC 4); B's `if-ne` at PC 2 targets PC 17 (match falls through to PC 4). Constructor and `onCreate` instruction streams, method IDs and frame sizes stay identical. The `onCreate` file offset moves because the prior code item is shorter in B.

The real JVM oracle exercises each source variant with one wrong view before and between two listener-dispatched clicks. Both labels are **0, 0, 1, 1, 2**. Independent Androguard instruction traces show 9 instructions for matched and 3 for wrong clicks in both, at different PCs. `classes-A.dex` / `classes-B.dex` are packaged unchanged, and `disassembly.json` records actual decoded paths for both.

## Verify or regenerate

Use the existing local JDK and the pinned official apksig 8.3.2 and D8 8.3.37 JARs. `build_fixture.py` uses a single ephemeral RSA‑2048 test identity for both v2-signed archives, with no keys or jars in the output. A new build changes the private/public signer and the signed APK bytes, not the reproducible D8 streams or manifest. No app was installed, no OS events were triggered, and the fixture does not claim the Rust guest click integration ran.

```powershell
python fixtures/signed_click_general/build_fixture.py --jdk 'C:\path\to\jdk' --apksig 'C:\temp\apksig-8.3.2.jar' --d8 'C:\temp\r8lib.jar' --verify-only
python fixtures/signed_click_general/build_fixture.py --jdk 'C:\path\to\jdk' --apksig 'C:\temp\apksig-8.3.2.jar' --d8 'C:\temp\r8lib.jar' --out "$env:TEMP\owned-click-general-new"
python fixtures/signed_click_general/verify.py
```

Optional `--json` on the verifier prints independent method metadata, decoded instruction bytes and matched/wrong PC paths. Archive hashes and public signer DER SHA‑256 are in `provenance.json`.
