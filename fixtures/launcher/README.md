# Launcher APK fixture

This tiny, deterministic **unsigned** APK is a parser / lifecycle-input fixture, not
a signed end-user app or evidence that a runtime has launched an Android screen.
It contains real compiled-format binary AXML and DEX 035 generated with Python
stdlib. There are no Google services, permissions, system images, external
resources, native libraries, or network calls in the file.

**Manifest:** package `com.example.launch`, min SDK 21, target SDK 28, exported
`.MainActivity`; a single intent filter includes both `android.intent.action.MAIN`
and `android.intent.category.LAUNCHER`. The `android` namespace is the standard
Android URI. Resource IDs and typed Boolean/integer values are encoded in AXML.

**DEX:** class `Lcom/example/launch/MainActivity;` extends `Landroid/app/Activity;`.
The public constructor calls its superclass constructor. The protected
`onCreate(Landroid/os/Bundle;)V` calls the superclass implementation and returns.
The activity sets no content view and intentionally has no visual success marker.
A runtime parsing this APK or resolving the Activity has **not** proved it
executed the lifecycle, displayed a window, or supports arbitrary apps.

From this directory, `python build_fixture.py` reproduces `launcher.apk`;
`python verify.py` checks byte-for-byte regeneration, digest, ZIP CRCs and DEX
integrity. `python verify.py --androguard` additionally checks the binary manifest
and instructions against an independent decoder (optional Androguard 3.3.5).
The independent check uses raw decoded attributes and `get_main_activities()`.
The 3.3.5 convenience wrapper `get_main_activity()` adds a superfluous dot to
fully qualified forms of relative names; this fixture preserves `.MainActivity`
as actually encoded, resolving it as `com.example.launch.MainActivity`.

SHA-256: `e8e0dcc40a6d306e0b986d3af67c3e04097df7beea7538480c9fa5aa8703a690`.

