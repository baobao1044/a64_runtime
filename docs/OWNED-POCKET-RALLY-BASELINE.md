# Pocket Rally: independent owned-APK baseline

Pocket Rally (`org.a64runtime.scoreboard`) is a separate pure SDK Java app.
The author received ordinary Android behavior requirements but did not
inspect the portable runtime or earlier app fixtures. The unaltered sources
and [independent interaction oracle](../fixtures/scorekeeper_sdk/ORACLE.md)
are pinned by file digest. It uses an XML layout with resource-backed text,
two different scoring buttons, and standard saved-instance-state handling.
It has no app dependencies, custom native code, permissions, networking, or
third-party assets.

The Windows CI build uses the hosted JDK 17 and installed Android SDK 35,
ordinary AGP 8.6.1, and [checksum-pinned Gradle 8.7][gradle]. It permits only
pre-existing SDK license configuration and disables SDK downloads. AGP's
isolated runner-local debug signer is test-only. The workflow checks ZIP/CRC,
alignment and APK Signature Scheme v2, then uploads the signed byte-identical
APK and its provenance before attempting execution. The fixture-only report
checks every central extra field and archive CRC; it distinguishes canonical
local extras from a short, zero-filled local alignment pad on the stored
Android resource table ([AOSP zipflinger][zipflinger]). Other failures stop
the comparison before the runtime is invoked. This does not change the
independent runtime admission checks. The signer and Gradle
caches are not artifacts. A new build may generate a different signature;
replay the exact APK artifact and pin from the original run rather than
treating a rebuild as the same input.

A separate job downloads the artifact by ID, verifies the independent build
pin and size again, and runs the unchanged Windows x64 Release build of
Wave 30 through `apk-portable-input-verified`. It records the first measured
stop, or actual labels, both distinct button behaviors, and cold launch if
the worker gets that far. A completed baseline can legitimately report a
compatibility stop instead of passing the app. The original Settings APK is
a separate pinned positive control. Reports do not include private action or
session handles. This is a headless desktop worker baseline, not visual
comparison, native Android execution, or evidence from an Android device.

[gradle]: https://gradle.org/release-checksums/

[zipflinger]: https://android.googlesource.com/platform/tools/base/+/refs/heads/mirror-goog-studio-main/zipflinger/src/com/android/zipflinger/LocalFileHeader.java
