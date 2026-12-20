# Phase 6G: signed shader source and owned real TCP loopback

Windows 457/457 release tests; format and all-target Clippy pass.
- Same signed v2 base plus either feature: Rust verifies and emits exact stored/deflated GLSL bytes. Both vertex/fragment sources independently allowlisted by SHA, then supplied directly to GL compiler. ANGLE GLES3 on Intel compiled the two fragments, and all 1,024 pixels were red or cyan as independently predicted. Reject wrong signer/unsigned/missing asset/unknown or wrong pinned shader before GPU. APK does not execute guest GLES API in this proof.
- Signed D8 Socket/stream path runs 14 actual guest opcodes and reaches a real, freshly opened private TCP listener at 127.0.0.1 on an OS-assigned port; wire request byte 37 and peer reply 42/99 plus EOF checked. It is not a service gateway. Denial/signature/fuel checked before bind; default virtual path preserved; no external traffic.
- Standalone per-session guarded guest heap has a 4KiB per block, 64KiB live and 64-block cap, no VA reuse; partial/free errors preserve state. Free physically unmapped the exact guest allocation; no native ABI hook yet.
- Next: architecture migration to reusable DEX structural decoder and typed state/CFG, rather than more per-fixture instruction templates. Roblox official client has not run.
