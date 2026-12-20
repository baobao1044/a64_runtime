# Phase 5D: linked scalar DEX execution
Windows: cargo test --offline --locked --release passed 310/310.
- Cross-42, cross-99 and cross-reverse through apk-dex: 42, 99, 42, matching independent JVM.
- Primary caller bytes stayed identical between the first two archives; switching only the secondary DEX changes the answer. Reversed ZIP order preserves resolution.
- Method IDs are local (reference 2 in caller, encoded definition 1 in callee). Resolution uses the symbolic no-argument integer method signature. Single shared budget: 5 works, 0 through 4 fail; separate recursive depth cap.
- Old D8 scalar smoke still passes. Unsupported legacy opcodes get a chance in the strict linked subset; strict linked errors never fall back.
- Linked profile: constrained public static ()I, straight-line scalar code, no <clinit>, no general ART, no Roblox.
- Next: execute small owned ARM64 function through the relocated pointer, 42 and 99 at two image biases.
