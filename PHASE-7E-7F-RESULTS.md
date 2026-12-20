# Phase 7E–7F results

## PT_TLS and four-session idle check (526 release tests at gate)
- Owned freestanding ARM64 ELF local-exec TLS: initialized 42 or 99, zero-fill read 0; 5 guest instructions per fixture. Private writable non-executable guest storage, no Bionic or real thread claim.
- 4 isolated signed test APK sessions retained distinct state across 25 seconds idle. Approximate sampled working set 5.55 MiB per process; no measured CPU-time increase at the sample resolution. Not a sustained soak or commercial APK benchmark.

## APK v3 verification (539 release tests at gate)
- Windows fmt, all-target Clippy and all 539 release tests passed.
- 8 dedicated integration tests with official apksig signed owned test artifacts. Both modern SDKs accepted authentic v3/dual; reject old modeled SDK, absent v3, wrong pinned signer, and corruption of signed payload or either signature. No fallback to v2.
- CLI: `apk-verify-v3 fixtures/signed_v3/v3-only.apk 28` and `apk-verify-v3 fixtures/signed_v3/v2-v3.apk 34` both passed. The encoded SDK range [24,2147483647] is distinct from the modern verifier's SDK 28 floor.
- Supports the tested RSA PKCS#1 SHA-256 profile only; this is package integrity, not a general publisher trust decision or Android installation.

## Chrome functional fixture
- `fixtures/chrome_local/` provides loopback-only HTML/CSS/JS with a deterministic button, scroll, reload and canvas pixel reference.
- 15/15 Windows HTTP fixture checks passed; no browser or Android APK launched in the proof.
- Official Chrome Android and Roblox remain separate unmet targets (see TARGET-ROBLOX.md).

