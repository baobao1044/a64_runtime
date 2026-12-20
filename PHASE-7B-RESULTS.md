# Phase 7B: DEX object/button variants + guest malloc/free ABI flow

Windows 492/492 release; format and all-target Clippy pass.
- Two authentic independently compiled signed D8 Click apps have distinct if-eq/if-ne callback layouts. The one typed register/field/control-flow UI runner executes both; neither requires a new fixed word template. Tests prove 0/0/1/1/2, exact startup/click fuel stability, signed-byte tamper refusal, wrong-view and paused dispatch no-op. Old template runner still rejects alternate B, as expected.
- Real owned LLVM ARM64 caller + two ordinary JUMP_SLOT/PLT entries: 22 ARM instructions and 2 modeled malloc/free events. Actual guest stores/loads 42 in its 16-byte allocation, frees, and returns 42; released block removed without re-reading it. Both independent placement orders passed, all budgets 0–23 publish no result, wrong role/slot and overlapping scratch/heap validate fail-closed. Provider marker BRKs both never execute. No host/native libc or arbitrary memory mapping.
- Next: merge shared Click callback with signed JNI PLT provider in one owned Activity. Preserve older proofs and scope. No official Roblox client run.
