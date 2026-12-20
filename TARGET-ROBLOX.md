# Roblox Android — compatibility stretch target
Decision 2026-12-18. Target package: com.roblox.client, official unmodified release. No game APK downloaded, installed or launched in this project at this point.

## Separate acceptance gates
1. Analyze only a legitimately obtained official package or complete split set: pin version/digest and record manifest, ABI, native libraries and resources. Do not assume dependency, compression or split details until the package is inspected. Do not bypass licensing or redistribute it.
2. Close platform gaps through our own fixtures: APK/split handling, resource and DEX loading, lifecycle, controlled Bionic/ELF/JNI, threaded app execution, GLES 3.0+ capability and correct error handling. Android 8.0+ and GLES 3.0 are published minimums, not evidence compatibility is achieved.
3. If allowed, viability and launch tests are separate from online gameplay: show first frame, test input/process stability, then network/login only in a supported authorized environment. Never call installation, first frame or static inspection proof of joining a game.
4. Roblox documentation warns that virtual environment use can be rejected. Test only where Roblox explicitly allows it (or on a supported unmodified physical device when specifically authorized). Never spoof hardware/device identity, patch app checks, forge attestation, or work around anti-cheat. Mark refusal as unsupported; do not retry to evade it.

## Official sources
- https://play.google.com/store/apps/details?id=com.roblox.client
- https://en.help.roblox.com/hc/en-us/articles/203625474-Roblox-Mobile-System-Requirements
- https://en.help.roblox.com/hc/en-us/articles/24275616578708-Anti-cheat-Messages
- https://en.help.roblox.com/hc/en-us/articles/49648939984916-Android-Remote-Attestation



## Current engineering blockers and acceptance probes

1. Android app runtime: APK probes run isolated subsets, not an installed userspace. Require a signed, owned SDK-built base/split set, same verified signer, complete ABI/density/resource selection, Activity launch, real objects/framework APIs, resource resolution and persistence through a single lifecycle. Then run actual official-client preflight only from an authorized distribution without changing the app.
2. Native app runtime: relative-only demo and narrow JNI paths are not Bionic. First require an owned NDK-style two-library dependency/import with traceable guest result; then add ABI, TLS, libc and synchronization proofs. Unsupported APIs fail explicitly.
3. Display and input: generated SVG is not EGL or GLES. Require guest-owned shader/texture data and real GLES3 pixel readback, then window/surface, resize/input and pause/resume. A host-drawn picture or version string is not evidence.
4. Authorization and trust are external to implementation. Use an official account with Edit access to its own place only when the intended test is allowed. A platform attestation or hardware-device refusal must be recorded as a limit, not bypassed. A legitimate launch and entry into an allowed experience must both pass before calling this target done. No APK from an unverified mirror.

Current status: no official Roblox APK has been run on this runtime. Android 8.0+ and OpenGL ES 3.0+ are vendor-published minimums, not guarantees.

## Independent compatibility track: Chrome for Android

Chrome is an additional acceptance target, not a substitute for Roblox. Do not bundle stock Android or Google services to pass it. Treat any required package, service, or split as a dependency to identify and report, not a reason to impersonate it. Google currently lists Android 10+ for Chrome: https://support.google.com/chrome/answer/95346?co=GENIE.Platform%3DAndroid. That is a support floor, not a promise that the runtime implements those Android APIs.

Run in this order and report each gate independently:

| Gate | Pass evidence | What it does not prove |
| --- | --- | --- |
| C0 - Platform probes | Signed app resolves resources; isolated renderer-like child starts under normal guest permissions and exchanges IPC; JNI/native loading, lifecycle, storage partitions, local network and GLES tests pass. | No Chromium or Chrome executed. |
| C1 - Chromium Content Shell | Pin an upstream revision and known Android ABI. Under normal isolation (no sandbox-disabling flags), load an owned local fixture; verify a JS result, DOM/input and a frame from guest rendering. Compare against a supported Android reference. | Open-source engine path, not Google Chrome. |
| C2 - Android WebView | Separately exercise a pinned legitimate provider via System WebView Shell or an owned APK: render the same fixture, verify navigation/input and process lifecycle. Record provider and revision. Do not substitute the host Windows browser for a guest provider. | WebView coverage, not proof of the Chrome app; optional independent diagnostic, not a requirement for C3 unless observed. |
| C3 - Official Chrome Android | Use an unchanged, legitimately obtained release and required split set. Record version, ABI, digests, and signing status. Open the app, show its first frame, then exercise an owned isolated test page: visible navigation, JS, scroll/canvas, two tabs, profile isolation and background/resume. No Google login/sync required for this test; don't disable security features to make it pass. | Not all sites, GMS features, or production browsing compatibility. |

Test networking only against a deliberately provisioned private fixture endpoint for this milestone; don't expose the experimental browser to arbitrary sites. Build or acquisition unavailable, missing provider/service, framework error, refused execution, and completed gate are distinct outcomes. Capture exit, first missing API or service, display evidence and expected/observed state. Check the same fixture on supported Android so runtime failures do not get confused with fixture errors. A Windows Chrome window, host WebView, or generic APK success never counts as C3.

Roblox remains independent: official unchanged client, supported or explicitly allowed test conditions, first frame and input, then entry into an authorized test experience. An integrity refusal is a recorded stop, not something to work around.

Primary WebView test reference: https://chromium.googlesource.com/chromium/src/+/main/android_webview/tools/system_webview_shell/

Status at addition: no official Chrome or Roblox APK run in this runtime.

