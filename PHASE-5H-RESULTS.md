# Phase 5H: position-independent ARM64 import

337/337 Windows release tests; strict Windows library Clippy passed.
- Owned LLVM consumer calculates GOT address from PC with ADRP, reads one imported data pointer through GOT, then reads the value and returns. All input registers can start zero; no host-side slot hand-off.
- Both providers and two distinct placements return 42 or 99 in 4 guest instructions, matching independent Unicorn. Fuel 3 stops immediately before RET. Without link, Unicorn faults on the dereference.
- Decoder checks signed ADRP offset and interpreter uses the pre-advance PC page, preserves flags and stack, and writes XZR as discard. Existing JIT only supports its prior narrow subset; no new JIT speed claim.
- ET_DYN import loader remains a small owned pattern, not Bionic, full ELF linking or Roblox.
- Next: v2 signed owned base/split package verification before trusting metadata.
