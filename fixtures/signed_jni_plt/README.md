# Signed JNI entry with a real AArch64 PLT import

Three owned test APKs have the same binary manifest (`com.example.nativefixture`, `android:versionCode=42`, no launcher) and unchanged `classes.dex` from javac and D8. `Smoke.answer()I` loads literal 37, calls the exact `private static native int nativeAnswer(int)` declaration, and returns its int result. Actual D8 uses `const/16; invoke-static; move-result; return`; the native flags are `0x10a` with `code_off=0`.

| APK | Bundled consumer export | Bundled provider result |
| --- | --- | ---: |
| `jni-plt-42.apk` | `Java_com_example_nativefixture_Smoke_nativeAnswer` | 42 |
| `jni-plt-99.apk` | same exact JNI export | 99 |
| `jni-plt-wrong-symbol.apk` | legacy `call_imported_u32` only | 42 if called, but JNI binding must reject it |

Each APK stores exactly its manifest, DEX, `lib/arm64-v8a/libconsumer.so` and `lib/arm64-v8a/libprovider.so`. A fresh ephemeral RSA‑2048 key signed them all in v2 (`0x0103`), with zero warnings from Google ApkVerifier on API 24–27. The positive controls differ only in their unsigned provider payload; the negative changes only its unsigned consumer payload, retaining the valid signature policy and Java method. No keys or compiler JARs are packaged.

`libconsumer.so` is also available standalone. LLVM built it from the exact owned `fixtures/arm_function_import/consumer.S` with only the external symbol renamed. It is byte-identical when linked against providers 42 and 99. The new JNI entry VA is `0x10278`, the real PLT stub `0x102b0`, and the sole `R_AARCH64_JUMP_SLOT` target `0x20398` (import `guest_imported_u32`, `DT_NEEDED libprovider.so`). The provider images are unchanged from that earlier fixture. The small guest entry ignores the JNI environment/class arguments and input integer; the provider leaf selects the result. This is a limited ABI fixture, not Android installation, Android-wide JNI, automatic `System.loadLibrary`, or a services test.

## Rebuild or verify

Use a local JDK, Python 3.8+, already installed LLVM/LLD, the pinned official Google D8 8.3.37 JAR and official Google apksig 8.3.2 JAR. The script checks both library hashes and does not download or install anything. Fresh test certificates deliberately change fresh signed APK fingerprints but not the DEX/ELF payloads. `provenance.json` records all fixture hashes and the public DER signer fingerprint.

```powershell
python fixtures/signed_jni_plt/build_fixture.py --jdk 'C:\path\to\jdk' --apksig 'C:\temp\apksig-8.3.2.jar' --verify-only
python fixtures/signed_jni_plt/build_fixture.py --jdk 'C:\path\to\jdk' --apksig 'C:\temp\apksig-8.3.2.jar' --d8 'C:\temp\r8lib.jar' --out "$env:TEMP\owned-jni-plt-new"
python fixtures/signed_jni_plt/verify.py --unicorn
```

`verify.py` independently checks AXML/DEX with Androguard 3.3.5, and the exact dynamic ELF symbol and PLT relocation with `llvm-readelf`. Optional Unicorn execution maps only the owned guest images and verifies both positive values along the genuine 12-instruction path at both bias pairs, with a restored stack/link register and the Java integer in X2. This is separate from the Rust signed APK dispatch gate.
