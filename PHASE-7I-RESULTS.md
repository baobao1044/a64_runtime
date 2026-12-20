# Phase 7I: signed Activity code → resource lookup → checked GLES pixels

On Windows, two owned APKs signed with the same test-only v2 signer ran through the Rust release CLI. Their D8-compiled classes.dex and compiled manifest are byte-identical. Both manifest application labels deliberately resolve to "Ignore this independent entry" (0x7f010000). The Activity instead loads 0x7f010001 at DEX PC 8 and invokes the real method reference TextView.setText(I)V at PC 11. Rust decoded the operand at execution time and resolved the chosen ID against that APK's checked resource table. Both calls ran with actual guest register and receiver checks, not a lookup of the manifest label.

| Owned fixture | Guest TextView | Verified pbuffer pixels | Ink pixels |
| --- | --- | ---: | ---: |
| resource-ui-A-v2.apk | Café 42 ☀ | 16,384 / 16,384 | 614 |
| resource-ui-B-v2.apk | Chào 99 ☂ | 16,384 / 16,384 | 595 |

Both unsigned payload archives rebuild identically from offline cached AAPT2 and D8; Google apksig verified both signed variants with the same ephemeral test signer. The Rust CLI verifies APK signature + content before executing this bounded Activity profile or writing output. It rejected unsigned and modified proof copies without creating a frame; it also refused to overwrite an existing output. This profile verifies integrity, not third-party publisher identity. Expected source/byte hashes and PC listings are in fixtures/resource_ui/provenance.json and classes-dex.txt.

For the graphics check the **guest** selects the string; the **host** rasterizes it with pinned Windows font/Pillow/FreeType into an alpha mask. A real OpenGL ES 3.0 shader draws it on an offscreen ANGLE/Intel UHD 620 pbuffer and reads pixels back. The two images matched independent expected pixels; nine negative controls (unsigned, blank, wrong variant, removed accent/symbol) were rejected. A repeated run and re-decoded PNGs matched the saved digests. Not a native Android compositor, an Android font stack, a visible game, or a stock browser.

Reproduce from this directory:

    cargo fmt --all -- --check
    cargo test --offline --locked --release --quiet
    cargo clippy --offline --locked --all-targets -- -D warnings
    cargo build --offline --locked --release --bin a64_runtime
    py -3 -B fixtures/resource_text_gles/probe.py

Full post-merge Windows release: **567 passed, 0 ignored**, 40 result groups; formatting and all-targets Clippy clean. See tests/resource_activity.rs, fixtures/resource_text_gles/windows-proof.json, readback-A.png and readback-B.png. Frontend recovery/repeat tests are reproducible with py -3 -B runtime_frontend/test_widgets.py -v (requires the desktop toolkit, withdraws window). Optional local read-only live journal viewer: py -3 -B runtime_frontend/live_log.py.

**Next checkpoint:** a first-party signed manifest with an independently declared service in a private process; record ordinary Android lifecycle/IPC isolation behavior and first unsupported framework operation. Test renderer disconnect/restart, rejection of unregistered calls, per-session state separation and a visible UI action without relabeling a host process as Android's sandbox. A legitimately supplied unmodified official input and an allowed test environment are still required for both commercial targets. Official Chrome Android and Roblox remain **not run**. No external model API, accounts, third-party app binaries, or real game access were used here.
