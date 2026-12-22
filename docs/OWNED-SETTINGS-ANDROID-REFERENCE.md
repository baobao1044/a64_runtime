# Owned Settings APK: independent Android reference

This tests the original signed Settings / Summary fixture on Android, not in
the repository runtime. It does not rebuild or re-sign the app. The input is
the 10,359-byte `settings-summary.apk` from [run 50858470631, artifact 17462832469](https://github.com/baobao1044/a64_runtime/actions/runs/50858470631/artifacts/17462832469),
SHA-256 `0aaed041ef79486c8eb000faa1540dcb685ac2dc7012af878cbc4190ec415dd9`.

On an already-authorized Linux x86_64 host with unprivileged access to
`/dev/kvm`, Android command-line tools, and a licensed API 35 AOSP image
(`system-images;android-35;default;x86_64`) and emulator, run from checkout:

    bash tests/owned_android_ubuntu.sh preflight
    bash tests/owned_android_ubuntu.sh reference /path/to/settings-summary.apk

The original sibling `SHA256SUMS` must be present. The SDK step either uses
preinstalled packages or asks the official stable manager to install missing
ones with stdin closed; it checks that existing SDK license records did not
change. Do not use a device, SDK, licenses, or credentials that are not
authorized for this test. A missing package, license, or KVM permission is a
blocker, not a reference pass. The test does not change host permissions,
request Android root, override settings, or connect to a personal device.

Expected Android UI observations (package-local UI hierarchy text and normal
tap/Back commands): Settings 0 → 1 → 2 → Summary: 2 → Back to retained Settings 2
→ 3 → Summary: 3 → force-stop and relaunch to Settings 0. Compare these
observations to the [Wave 18 Windows report](https://github.com/baobao1044/a64_runtime/actions/runs/50936698170/artifacts/17495189263)
without inferring pixel parity, emulator/device interchangeability, or support
for other apps. Runner status and scoped observations are the only artifacts;
raw emulator/SDK output, view dumps, and screenshots are not published.

References: [GitHub hosted Linux runner capabilities](https://docs.github.com/en/actions/reference/runners/github-hosted-runners),
[Ubuntu runner inventory](https://github.com/actions/runner-images/blob/main/images/ubuntu/Ubuntu2404-Readme.md),
[Android SDK manager](https://developer.android.com/tools/sdkmanager),
[Android emulator CLI](https://developer.android.com/studio/run/emulator-commandline).
