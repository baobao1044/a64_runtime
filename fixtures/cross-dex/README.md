# Cross-DEX static invocation

Three unsigned, first-party APK fixtures test a real file boundary. Each has one class definition per DEX, a binary manifest for `com.example.cross`, no launcher, no Android services, and no native code.

| APK | Only difference against cross-42 | Expected Java result |
| --- | --- | --- |
| cross-42.apk | Reference fixture | 42 |
| cross-99.apk | Only the bytes in classes2.dex change | 99 |
| cross-reverse.apk | Only ZIP member order changes | 42 |

In primary DEX, `Lcom/example/cross/Entry;->answer()I` executes `invoke-static` targeting `Lcom/example/cross/Helper;->value()I`, followed by `move-result v0; return v0`. The secondary DEX defines that helper with `const/16 v0, 42` (or 99) and `return v0`. Androguard decodes the reference as method ID **2** in the caller, but its definition has ID **1** in the callee. A raw index must not be forwarded into the other DEX table.

## Verify and rebuild

Run from the project root:

~~~powershell
python -B fixtures/cross-dex/verify.py
# Optional independent disassembly using Androguard 3.3.5 already available on PYTHONPATH:
python -B fixtures/cross-dex/verify.py --androguard
# Supply a local JDK and Google's D8 8.3.37 (same hash/official source as fixtures/standard).
python -B fixtures/cross-dex/build_fixture.py --jdk C:/path/to/jdk --d8 C:/path/to/r8lib.jar --out C:/temp/cross-rebuild --compare fixtures/cross-dex
~~~

The build compiles checked-in Java with real javac, runs the Oracle class on a JVM for **both** values, compiles each class independently using D8, verifies each DEX035 checksum, then packages the original D8 output unchanged. Only the manifest encoder is shared with `fixtures/standard/build_fixture.py`. The helper source template takes exactly one substituted integer.

Two clean Windows builds using javac 25.0.5 and D8 8.3.37 produced identical APK bytes for all three files. SHA-256 digests and reference JVM results are in `provenance.json`. `verify.py --androguard` checks the actual APKs and disassembles both methods without using this project's DEX reader or runtime. These are compiler/JVM/packaging/bytecode checks, not an Android installation or a claim that any guest runtime can execute the call.
