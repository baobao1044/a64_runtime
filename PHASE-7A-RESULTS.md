# Phase 7A: shared DEX decoder and verified scalar control flow

Windows 478/478 release, fmt and all-target Clippy pass.
- Modern immutable structural decoder retains original opcode/PC with typed local-ID operands. Real javac/D8 Java programs use different branches/register layouts through one CFG runner. JVM and independent Androguard oracle matched 42/42/-17 with 35/43/20 steps; one less fuel refuses output. Definite assignment across reachable joins and bounded analysis before execution.
- Legacy integer VM now uses the same decoder with a narrow per-PC legacy input profile. Existing accepted opcodes/error precedence, O(1) decoded PC fetch, relative branches, instruction accounting and linked fallback preserved; snapshot differential found no runtime/error difference in 3,245,729 generated/swept cases. This is a sampled legacy differential, not general DEX correctness.
- Modern object instruction forms exist as typed structural data only; next evaluate real one-class Click D8 variants without an exact word template, no extra host capabilities.
- Native side: exact-empty span check and GuestArena ownership with no numeric VA reuse; next owned dual malloc/free JUMP_SLOT provider is a modeled probe, not Bionic.
- Test commands: cargo test --offline --locked --release --test dex_cfg --test dex_shared_decode --test d8_smoke --test cross_dex_calls; cargo clippy --offline --locked --all-targets -- -D warnings.
- No official Roblox APK run.
