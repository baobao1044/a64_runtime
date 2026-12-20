# Handler and split metadata — Windows.
- Verified APK Dalvik onCreate requests three Handler.postDelayed calls from bytecode, then modeled Runnable.run updates count 1, 2, 3 at virtual 1000/2000/3000 ms. Budget failure rolls back poll (state, queue, and clock), retry succeeds. See fixtures/heartbeat/verify.py and tests/heartbeat_smoke.rs.
- Verified CLI: cargo run --offline --locked --release -- apk-heartbeat fixtures/heartbeat/heartbeat.apk.
- Split verifier sorted actual base/config APKs by declared identities; matched v42 and rejected v43 against v42. Third-party verifier Androguard agreed on all four compiled manifests. Command: cargo run --offline --locked --release -- apk-splits fixtures/split/config.arm64_v8a.apk fixtures/split/base.apk fixtures/split/config.en.apk.
- At the timed/split gate 265 release tests passed, then 268 on the independent rerun including three new exact DEX-member tests. Treat this as virtual-time execution, not a long-run real session. Split metadata is not signature or install verification. Roblox not downloaded, installed or executed.

