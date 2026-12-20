# Phase 6B: DEX dispatch across separately signed APKs

363/363 Windows release tests; strict library Clippy passed.
- Google-signed-with-test-key v2 base + feature split are verified first for signature, archive coverage, package/version and common signer; no release-publisher trust assertion.
- Same base D8 Entry invokes Helper, defined only in a separate APK's local classes.dex. Alternate signed feature changes 42 to 99, reversed caller order still correct. File-local method IDs differ (reference 2, definition 1); aggregate units globally unique, no ZIP-order fallback.
- Shared 5-opcode fuel; 4 rejects. Missing feature, duplicate split, wrong signer and entry outside base fail.
- New entry: apk-split-dex-verified <class> <method> <base.apk> <feature.apk>.
- One bounded scalar call is not Android installation, lifecycle, Android resources or Roblox.
