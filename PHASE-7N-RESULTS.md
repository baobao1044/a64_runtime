# Phase 7N — One signed APK drives callback, Button input and frame output

Verified on the project Windows machine. The owned APK was linked by AAPT2 and compiled by D8; Google apksig verified the exact v2 test signature, and the unsigned artifact reproduced byte-for-byte. The manifest/resources and nine Binder methods' semantics and catch tables match 7M; the launcher is the new UI Activity. The exact signed APK SHA-256 is 74a50fcc9adb71aba304c672c4892e4e7f49f4cda0a7e8ddb83d39b09f8dfe16. This does not imply trust in an arbitrary APK with a valid signature.

## Same APK and same long-lived worker

- The guest Activity constructor and onCreate create its Button, set the listener to the same guest Activity, attach the view, construct and bind its checked private Service, and render initial text **0** from real guest fields. Across constructor, callback preparation and render, the Activity profile has 31 guest instructions in its onCreate setup trace.
- The signed app's exact previously verified DEX callback and client/server route set its connection field to **42**. Android source does not call render from the callback: the currently displayed label stays **0** and only a real listener event calls render. In this host runtime the Button, framework, lifecycle and connection object references are typed models, not Android OS View/Binder.
- One persistent worker accepts only an event for its attached guest Button at the logical input boundary (no untrusted arbitrary target ID). Its actual five onClick and nine render instructions increment the guest's own taps field and use `Integer.toString(lastReply + taps)` and the guest `setText(CharSequence)` call, producing **43**, then **44**. When disconnected, the guest callback resets lastReply to zero and the stored view remains until a further click renders **3**. Reconnect sets 42 again without repaint; the fourth input renders **46**.
- Independently checked signed DEX traces: click `0,2,4,6,9`; render `0,2,4,6,8,9,c,d,10`. An in-memory DEX negative test that changes the increment changes the result, not the expected output. A separate altered signed archive from a scratch copy is rejected before READY, as are unsigned and the other legitimately signed owned archive. Wrong field refs, invalid inputs, and insufficient fuel do not publish new UI state.

## Windows evidence and outputs

Two full release probes used separate private Windows worker pipes and an independent signed-code oracle. No host-supplied test labels feed the main worker. For the first long-lived process, Windows pinned-font rasterization and EGL 1.5/GLES 3.0 ANGLE on Intel UHD 620 / Direct3D11 produced three 128×128 RGBA8 readbacks (0, 43, 44), all 49,152 pixels bit-for-bit against the independent masks. PNGs are actual offscreen host readbacks, not Android screen captures. The second process stayed isolated. See `fixtures/binder_ui_process/windows-proof.json`.

The Windows Tk viewer (`py -3 -B runtime_frontend/binder_ui_viewer.py`) holds one persistent signed-fixture worker. All 9 protocol/controller tests passed, including the real worker. A separate withdrawn Tk test invoked the actual Button and lifecycle handlers: displayed 0→43→44→3→46 and closed cleanly. No visible desktop window was opened during verification. Re-run with `py -3 -B -m runtime_frontend.smoke_binder_ui_widgets`.

    cargo fmt --all -- --check
    cargo test --offline --locked -j 1 --release --quiet -- --test-threads=1
    cargo clippy --offline --locked -j 1 --all-targets -- -D warnings
    cargo build --offline --locked -j 1 --release --bin a64_runtime
    py -3 -B fixtures/binder_ui_process/probe.py

**647 Windows release tests passed, 0 ignored, 41 result groups**; fmt and all-targets Clippy checked. The probe input is the signed first-party file pinned by SHA-256; artifacts, PNG readbacks and hash are stored beside the probe. Test child processes terminated; no other apps/settings changed.

## Vendor readiness: still not run

This proves a user-visible pattern across guest callback, input and frame in one owned APK, not Android app installation or general ART/framework, Android kernel Binder, unmodified Chrome rendering, or Roblox. Commercial targets still need legitimately obtained unchanged approved APK/split sets and a supported or authorized test environment. Before vendor launch, generalize beyond one fixed Activity profile and test a broader signed ordinary app with resource loading, activity/task lifecycle, common typed objects, native dependencies and renderer/process permissions; do not disable or bypass protections if the official runtime refuses it.

