# Independent DEX wide-result component

`WideActivity.java` is an owned DEX-only fixture, independent of Garden Tally.
The Windows build job uses preinstalled Android SDK 35 Build Tools
([D8](https://developer.android.com/tools/d8),
[AAPT2](https://developer.android.com/tools/aapt2), dexdump) and JDK 17. It
freezes one small ZIP containing the compiler's `classes.dex` and binary
manifest before either test runner uses it. Both hosts replay the
[original frozen artifact](https://github.com/baobao1044/a64_runtime/actions/runs/51014602835/artifacts/17528242413)
(`owned-wide-dex.zip` SHA-256
`923307bdc1af8e1d6bd8da3dd26188aaca6e25d009da520a22e8b6e5fa7f72f8`).
The original Windows compiler checkout used CRLF; the verifier checks its
exact source hashes against that representation of the pinned Git blobs
without rebuilding or changing the archive. This is an unsigned diagnostic
container, not an installable package or a fixture for the signed launcher.

The existing `apk_exec_probe` executes the compiled DEX: `reading(II)J` forms
a signed long from two register values, `relay(II)J` calls it and returns
through `move-result-wide` and `return-wide`, and the Activity emits the exact
values from guest code. The oracle is two independently observed wide results
and their constituent words, a small negative wide result, and a separate
ordinary narrow result:

```text
14119469778|-11650333998|-14|3:1234567890|-3:1234567890|-12
```

A small instruction budget stops before the compiler-recorded `return-wide`
in the first relay, with no preview published; an independent fresh execution
of the same bytes returns the full result. This development probe is not a
persistent session and this is not a session rollback test.

Separately, the unchanged Wave 66 harness loads the original Garden Tally
ARM64 library via the checked guest ELF linker and calls the real owned
`(int,int)→long` export. Its X0 value is **never fed into** the DEX component.
There is no existing end-to-end jlong path in this revision:
[`apk_exec_probe` stops at native declarations](https://github.com/baobao1044/a64_runtime/blob/4411726bf7c7e4e2039bf1be18f253617878511f/src/apk_exec_probe.rs#L9243-L9252);
[the signed ClickArg JNI boundary returns jint/W0](https://github.com/baobao1044/a64_runtime/blob/4411726bf7c7e4e2039bf1be18f253617878511f/src/signed_click_arg_jni.rs#L131-L155);
[portable DEX results are scalar or object](https://github.com/baobao1044/a64_runtime/blob/4411726bf7c7e4e2039bf1be18f253617878511f/src/dex_decode.rs#L52-L55).
No behavior, APK admission, framework support, or signer is changed. The
original Garden Activity and actual Android/device presentation are not proved.

To replay on a matching Release host, extract the compiler receipt and ZIP
together, use the frozen archive SHA-256 from the build job, and run:

```text
python -B fixtures/owned_dex_wide/component.py verify --frozen <artifact-dir> --pin <archive-sha256> --out <proof-dir> --triple x86_64-pc-windows-msvc
```

The Linux triple is `x86_64-unknown-linux-gnu`.
