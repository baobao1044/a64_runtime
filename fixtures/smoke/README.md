# Smoke APK

A small unsigned Android-format test package, not a desktop ZIP renamed to APK.
It contains a binary Android manifest and a Dalvik DEX 035 file. Both ZIP
members use method 0 (STORED); there are no Android or Google libraries,
permissions, native libraries, resources, activities, or launcher entry.

- Package: **com.example.smoke**. Min SDK 21; target SDK 28.
- Method: **Lcom/example/smoke/Smoke;->answer()I**, public static, zero arguments.
- The two Dalvik registers start with 6 and 7; multiply them and return 42.
  No mocking of the return constant is needed.
- SHA-256: **123edbd2410b8688bf5c22888f4ed4297a48209068395cea358afd8c56da7f33**.

Rebuild without external tools: from this directory, run
**python build_fixture.py** (or **python build_fixture.py --out some-other.apk**).
The output is byte-for-byte deterministic. Run **python verify.py** for
archive, reproducibility, checksum and DEX signature checks. With the optional
third-party Androguard 3.3.5 available, **python verify.py --androguard** also
parses the real manifest and independently disassembles the Dalvik instructions.
The generator requires Python 3.8+ standard library only. Checking the
optional external disassembler does not make it a project/runtime dependency.

In this phase, running the APK means reading its DEX and executing the named
method with our runtime. It does not mean installing it, starting an Activity,
rendering an Android screen, testing JNI, or running an arbitrary APK.
This fixture has no APK signing block or JAR signature. The SHA-1 inside the
DEX header is a format integrity field, not an APK signature.
