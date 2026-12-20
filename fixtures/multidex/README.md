# Owned multidex fixtures

Both fixtures are unsigned ZIPs containing exactly AndroidManifest.xml, classes.dex and classes2.dex. They are test inputs for global class lookup, not installable app demonstrations.

| Archive | classes.dex (primary) | classes2.dex (secondary) |
|---|---|---|
| multidex-textview.apk | `Lcom/example/smoke/Smoke;` | `Lcom/example/textview/MainActivity;` |
| duplicate-class.apk | `Lcom/example/textview/MainActivity;` | same Activity (deliberate duplicate definition) |

The binary manifest is copied byte-for-byte from ../textview/textview.apk. Its package is com.example.textview and its launcher is .MainActivity. Both source DEX files are unchanged from the neighboring owned fixture APKs, whose SHA-256 values are pinned by the build script. No Android SDK, Google services, external APKs, signing keys or runtime dependencies are used to build them.

From this directory:

    python build_fixture.py
    python verify.py
    python verify.py --androguard

The optional final check needs Androguard 3.3.5 on the Python path. It uses its APK manifest parser and Dalvik class definitions (not string search) to verify the launcher and the exact primary/secondary class sets. The stdlib-only checks cover deterministic regeneration, exact archive members, original bytes, ZIP CRCs, and both DEX header checksums.

SHA-256:

    99f695d67cac02be6618b99b7530df5273a8f72d9c14703128e0fd0e4c53511a  multidex-textview.apk
    f9f0d4792ad5d62ac58123e2b8b3b203f6fc7035bc24b8ad0d1351a6fdb6e041  duplicate-class.apk
