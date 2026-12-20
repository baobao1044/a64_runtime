# Phase 6E: signed click lifecycle, native-window graphics, modeled C ABI

Windows 431/431 release tests; format and all-target Clippy passed.
- Signed D8 Button launcher verifies actual registration and callback bytecode. Live test session labels 0/0/1/1/2 across wrong view, active click, paused drop, resumed click. Matches owned JVM oracle for active event behavior; lifecycle gate is host-paused, not application onPause/onResume execution. Startup 11 and matching callback 9 guest opcodes. 8-step click does not commit.
- Optional Windows probe: real hidden HWND and EGL window surface (no pbuffer), one own WM_APP palette event, two native swaps; actual 1,024 RGBA pixels per frame match independently computed bytes. This is not desktop presentation, APK input, or Android graphics support.
- Eager PLT owned C ABI fixture: actual 10 ordinary guest instructions + 1 strictly intercepted and budgeted memcpy call, no real libc or native provider body. Count 0..4096, protected ranges/guards and full pointer prove safety. Independent Unicorn executed the owned compiled C implementation and checked the bytes; its retired guest count differs from the modeled hook by design.
- Verified op: cargo test --offline --locked --release; python -B fixtures/gles3_window/probe.py
- Loopback broker is virtual only. Next stage signed DEX Socket calls with manifest+explicit grant, no real sockets. Roblox has not run.
