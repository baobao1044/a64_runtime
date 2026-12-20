# APK Hosting Runtime — v0 design

## Product
Windows-first Android runtime for leaving legitimate APKs running unattended. Optimize reliable working sessions per GiB and idle host CPU, not maximum FPS. Keep a preview available on demand. Do not change Android application behavior or count a frozen app as running.

## Host baseline — 2026-12-18
Intel Core i5-8250U (4 cores / 8 threads), 11.9 GiB RAM, Intel UHD 620 + Radeon 520. Windows reports a hypervisor present; Android Emulator WHPX acceleration is still unverified. Android Emulator, platform-tools/adb and AVDs were not found in the standard SDK/user locations. No APK, VM, or benchmark has been run yet.

## Architecture
1. Runner adapter: official Android Emulator as the reference runner, x86_64 image with Windows Hypervisor Platform, managed lifecycle, explicit instance serial, headless option, guest boot/health probes, per-session data directory. Compare graphics modes rather than assuming that no-window eliminates rendering work.
2. APK inventory: inspect native library ABI entries without installing. Prefer x86_64 when available. ARM-only native libraries need ARM-to-x86 translation on this Intel host. AOSP Native Bridge is an interface, not a translator. Evaluate a supported image or properly licensed implementation separately, and only claim compatibility per tested Android/API/ABI profile. Cover 64-bit ARM first and measure whether 32-bit is required. No proprietary translator bundling assumed.
3. Physical phone adapter: optional ADB via USB or user-approved wireless pairing. Use the same lifecycle/reporting contract where applicable, but label phone results separately and do not assume emulator snapshots work on phones.
4. Session manager: isolated mutable data, optional snapshot for faster startup only after parity checks, backoff and clear reason on restart. No unsupported changes to host features or firmware. Prefer not to run third-party APKs on a physical device with personal data.

## First benchmark
Single reference VM, then 2/4/6 instances up to memory pressure. Same machine, APK, app version, Android/API where comparable, display resolution, workload, duration and network. Include a simple APK and separately a real ARM-only APK, when available. Record cold boot to usable app, warm restore time, host committed RAM/private working set, CPU, optional power, app heartbeat/foreground state, and 8–24 hour crash/restart counts. Cross-check app behavior (network and work progress as applicable), not just process existence. Record initial 30-minute measurement separately from soak. No superiority claim without a reproducible comparison measured on this machine.

## Next technical gate
Provision a reference runner, run emulator -accel-check, bring up one x86_64 guest, and collect a verified headless baseline before building a translator. Pin SDK/image versions and confirm host acceleration; do not assume present means usable.

## Primary references
- https://developer.android.com/studio/run/emulator-acceleration
- https://developer.android.com/studio/run/emulator-commandline
- https://developer.android.com/ndk/guides/abis
- https://android.googlesource.com/platform/art/%2B/835f5dea1d/libnativebridge/README.md
- https://developer.android.com/tools/adb

