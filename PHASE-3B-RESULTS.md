# Hybrid multiregister JIT and compressed APK — Windows release
- 175 tests passed, no failures; rustfmt and strict Clippy passed.
- Win64 native straight-line MOVZ and ADD/SUB immediate over proper W/X register semantics; fuel, precise state, flags, memory, branches and return semantics remain with the interpreter when outside this deliberately supported subset. Tested 33 budget points across two real LLVM-produced guest images; CPU state and guest memory equal the reference. Distinct immutable code at identical guest PC produced correct results. No performance claim.
- APK inventory lists manifest, DEX names, native ABIs and compressed entry counts, and does not run or authenticate an APK.
- Added ZIP method 8 raw DEFLATE for classes.dex/manifest; legacy methods stay STORE only and zero-copy. Decoder matched 480/480 independent Python zlib streams. The check spans multiple block types/strategies; it is not a proof for all possible archives.
- Ran apk-preview on the independently rebuilt compressed copy of our TextView APK. Output SVG is byte-identical to STORE variant (SHA-256 7484185e6f84a0fb8af5b54eb684e7cf0769dde93621cc8c42bfcda429fc80da). Neither APK is claimed installable; both are own unsigned inputs.

