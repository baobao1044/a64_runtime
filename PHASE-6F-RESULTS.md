# Phase 6F: input-to-GLES window and virtual network

441/441 Windows release tests; format and all-target Clippy passed.
- Own hidden Win32 EGL window dispatches only its signed fixture events to one persistent Rust child. Guest D8 callback persists label 0 to 1 to 2; wrong view and paused event do not mutate. Actual guest labels, not host oracle inputs, control same renderer on three swaps with physical GLES3 ANGLE. 1,024 pixels per frame independently match reference. Shader stays host-owned; no desktop visibility, raw hardware input or Android compositor.
- A real signed D8 Socket/stream sequence writes 37 to a virtual in-memory broker and reads 42/99. Exact 14-opcode profile; 13 or explicit/no-manifest grant rejects before peer sees a request. Exact deadline succeeds; silent/late peer times out, no return value. No OS socket, DNS, host or external traffic.
- Reproduce: cargo build --offline --locked --release; python -B fixtures/gles3_click_window/probe.py; cargo test --offline --locked --release --test signed_loopback.
- Next: prove application-supplied shader bytes safely and keep narrowing all application compatibility blockers. Not an APK installation or supported Roblox run.
