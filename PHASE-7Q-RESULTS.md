# Phase 7Q — Shared manifest Activity runtime across canonical DEX units

An authorized running Android device/emulator was not available. Read-only Windows discovery found an adb.exe on PATH but no standard configured Android SDK emulator, known running emulator, or existing standard ADB server listener. ADB was not started, no package was installed, no settings were changed, and no device was probed. See docs/ANDROID-REFERENCE-7Q.md. The independent JVM source run uses small Activity/Bundle stubs; it is not an Android comparison.

## Actual signed package behavior

- Two unchanged first-party signed APKs contain the exact same canonical classes.dex/classes2.dex payloads swapped. Both manifest entries select the same ReportScreen Activity; its definition is genuinely in unit 1 and unit 2, respectively. The signed duplicate control deliberately puts the same class-bearing DEX in both members. A valid signature alone must not make duplicate class ownership acceptable.
- The reusable portable backend reads per-unit definitions and reference tables, interns fully qualified class/method/field identities and exact prototypes globally, and links only within the authenticated package's canonical DEX classpath. Exact supported framework stubs are still narrow. In-memory operand relocation is at checked decoded instruction boundaries; original code-unit program counters, branch offsets and signed archives are preserved. Unit/local symbols are not assumed to share numeric IDs. The legacy strict single-DEX path remains tested.
- A modeled cold Activity runs its actual constructor/onCreate plus report on the same guest object. It constructs Book, writes and reads other-unit fields, constructs TripleBranch with the other unit's superclass constructor, dispatches a real Branch.score call to TripleBranch.score, and calls RoutingMath.adjust in the other unit. State is not a host-generated 59. A same-source Java stub oracle observes 0→59 and a distinct untouched object still 0.

## Windows verification

Two independent Windows release probe runs verified the signed artifact hashes, matching binary manifest, exact DEX byte order reversal, real per-DEX class definitions and all nine dispatch callsites. Launcher origin is 1/2 respectively and both report **59 in 31 guest instructions**. The probe identifies three actual selected cross-unit call edges and five int/reference field sites across units; the original local Branch.score ID 3 resolves to TripleBranch.score ID 10, while RoutingMath.adjust local ID 8 resolves to its actual declaration ID 4 in the other unit. Exact fuel 31 passes and 30 produces no partial stdout. Six negative controls include an independently apksig-verified duplicate-class archive, unsigned and one-byte tampered copies. No worker was left. See fixtures/portable_multidex_process/windows-proof.json; binary SHA 597834e273be991e4c8be0056ede3ac43f7764ee3e5e39411ac778d8b6cb9f09.

    cargo fmt --all -- --check
    cargo test --offline --locked --release -j 1 --quiet -- --test-threads=1
    cargo clippy --offline --locked -j 1 --all-targets -- -D warnings
    cargo build --offline --locked --release -j 1 --lib --bin a64_runtime
    py -3 -B fixtures/portable_multidex_process/probe.py

**682 Windows release tests passed, 0 ignored, 41 groups**; fmt and fresh all-target Clippy passed. The one-job QA receipt is fixtures/portable_multidex_process/qa-windows.txt; final executable SHA matches both replayed probes. No Android OS/official Chrome/Roblox launch, UI comparison, ADB/device operation, system setting or app-protection change.

## Next gate

The same reusable loader/lifecycle now crosses DEX units, but current framework bridge is not Android. See docs/PORTABLE-ANDROID-VIEW-NEXT.md. Extend ordinary guest resource/view/input APIs through this shared backend, keeping careful ownership and bounds and explicit unsupported outcomes. Preserve a signed standard SDK example with real visible updates for a later explicitly authorized Android reference. A legitimate device and explicit scope for installing/testing a test fixture is the missing comparator; vendor packages still need legitimate unchanged acquisition and a supported/allowed environment separately.

