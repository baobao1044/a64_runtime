# DEX-to-native call fixture

This first-party unsigned APK is input to the project's explicit native binding test,
not a launcher or an installable product. It contains exactly three STORED ZIP
members: binary AndroidManifest.xml (package com.example.nativefixture), DEX 035
and lib/arm64-v8a/libnativefixture.so (owned, separately reproducible ARM64 ELF).
It requires no GMS, system image, permissions or network. It does not implement
System.loadLibrary or JNI discovery; the host must register the fixture explicitly.

Smoke.answer()I puts 37 in v0, calls its own public static native nativeAnswer(I)I
using format 35c, then moves and returns the int result. The native declaration has
access flags 0x109, code_off=0. The guest library exports
Java_com_example_nativefixture_Smoke_nativeAnswer and adds five to its int argument.
Standalone classes.dex contains exactly the bytes bundled in the APK.

Rebuild the companion library following ../jni/README.md if absent; from this
folder run python -B build_fixture.py and python -B verify.py. With Androguard
3.3.5 available, python -B verify.py --androguard independently decodes the
package, binary manifest and bytecode and verifies native flags, signature,
method reference, register/argument counts and instructions. This checks the
input fixture, not host execution, Android installation or Android-wide JNI.

APK SHA-256: 0110c7515688d1f386fc77f730f05d86051355929dc2ec79056e07baf6cac23a
DEX SHA-256: b08cafa786a01e60a1ac24df339c4ac3308cf5ab54d0e00d6b30309a5c29a42c
