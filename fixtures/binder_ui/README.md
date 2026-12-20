# Phase 7N: owned Binder + Button fixture

This APK uses the same package, binary manifest, and three Echo classes as the 7M Binder Activity fixture. The new MainActivity implements `View.OnClickListener` and the genuine compiled code shows this flow:

1. `onCreate` constructs a Button, stores it, installs itself as the listener, and attaches the same Button as content. It constructs and stores one EchoConnection, requests an explicit bind to the package-private EchoService in `:worker`, then calls `render`.
2. `render` gets the retained connection's `lastReply` and Activity's `taps`, performs Java signed int addition, converts the result via `Integer.toString`, and calls the retained Button's `setText(CharSequence)`.
3. `onServiceConnected` updates the connection field only. It does not render or hold a Button reference. `onClick(View)` increments `taps` and calls `render`.

When modeled in that order, expected text is `0` initially and remains `0` after the callback writes `42`; click 1 and click 2 then render `43` and `44`. These are expectations from the source and DEX, **not** claims that this builder installed, launched or measured the app on Android. The runtime must separately check the listener receives clicks only for the attached Button.

- `binder-ui.apk`: unsigned; two independent builds matched byte-for-byte.
- `binder-ui-v2.apk`: same manifest, resources and DEX, v2-only with an ephemeral RSA-2048 test key. Google apksig checked API 24 through 27, zero warnings.
- `provenance.json`: artifact, payload, and cached build tool SHA-256 digests.
- `AndroidManifest.bin`, `dump-xmltree.txt`: exact AAPT2 binary manifest and AAPT2 metadata dump verified for both APK forms.
- `classes-dex.txt`: code-unit offsets, raw instructions, register counts and resolved references for all 13 methods.
- `compare_binder_activity.py`: local read-only comparison. Checks the four copied source files, AAPT2 payloads, all nine unchanged symbolic Echo method instruction streams, and the three real try items with catches/finally.

## Offline reproduction (Windows)

Pass an existing empty output directory, Temurin JDK 25.0.5, and files matching the D8, AAPT2, API 34 android.jar and apksig hashes saved in provenance. Re-signing with a fresh test key preserves payloads but not the certificate or signed APK hash.

```powershell
py -3 -B fixtures/binder_ui/build_fixture.py --jdk 'C:\path\to\jdk' --d8 'C:\path\to\r8lib.jar' --aapt2 'C:\path\to\aapt2.exe' --android-jar 'C:\path\to\android.jar' --apksig 'C:\path\to\apksig-8.3.2.jar' --out 'C:\existing\clean-output' --compare fixtures/binder_ui
py -3 -B fixtures/binder_ui/compare_binder_activity.py
```
