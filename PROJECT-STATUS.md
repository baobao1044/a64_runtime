# Current checkpoint: 2026-12-18 12:28 UTC

Verified on Windows (release): 294 passing tests at the phase 5C gate. See PHASE-5C-RESULTS.md. Dotmail accepted this milestone report; do not resend.
- APK samples: JNI both directions on bounded fixtures; retained counter across new processes and isolation by session; virtual timer callbacks; split metadata only (PHASE-5B-RESULTS.md).
- APK compiled by D8: two integer methods agree with JVM. Another APK starts its preview from classes2.dex and prints guest content in SVG.
- ELF ARM64 relative relocation: actual guest memory pointer and data verified at two image bases; this fixture was not executed.
- PHASE-5D-RESULTS.md: linked static calls across DEX, verified 42, 99 and reversed ZIP => 42 on Windows. Exact shared fuel 5 succeeds, 4 fails. 310 release tests passed; Dotmail accepted the milestone report; do not resend.
- PHASE-5E-RESULTS.md: owned ARM64 ET_DYN returned 42/99 by executing three guest instructions via a relocated pointer at three addresses. Budget 2 stops before return. 313 release tests and strict library Clippy passed. Dotmail accepted the milestone report; do not resend.
- PHASE-5F-RESULTS.md: Java/D8 MainActivity generates the two distinct SVG text controls on Windows. 320 release tests and strict library Clippy passed. Dotmail accepted the milestone report; do not resend.
- PHASE-5G-RESULTS.md: 331 release and strict library Clippy passed. Rust executed owned ELF data import across libraries (42/99, two bias orders), and APK bytecode controlled four host GLES3 readbacks (all 1,024 pixels per mode, invalid rejected before draw). Dotmail accepted combined report; do not resend. Shader is host-owned, not Android window or guest GLES API.
- PHASE-5H-RESULTS.md: ARM64 uses ADRP to find its own GOT; 337 release tests. PHASE-6A-RESULTS.md: authenticates owned split APK signatures against Google apksig; 357 tests. PHASE-6B-RESULTS.md: signed code split dispatch returns 42/99 through separate physical APKs; 363 tests. Dotmail accepted all three, do not resend.
- PHASE-6C-RESULTS.md: real signed D8 APK runs JNI export via 12-step eager PLT into second ARM64 lib, returns 42/99. Exact native and signature controls pass; DEX operand 37 is placed in W2, providers just return constants. Signed raw asset base/split proof passed; 390 release and fmt/library Clippy. Dotmail accepted combined report; do not resend.
- PHASE-6D-RESULTS.md: owned signed MainActivity obtains native 42/99 by real JNI/PLT/DEX, then builds TextView via Integer.toString. 28 steps exact, 27 no SVG, 398 release + fmt/library Clippy. Dotmail accepted report; do not resend.
- PHASE-6E-RESULTS.md: signed D8 click session 0/0/1/1/2, owned hidden EGL window real swaps and readback (host events only), ARM64 PLT modeled memcpy checked. 431 release, fmt and all-target Clippy. Dotmail accepted; do not resend.
- PHASE-6F-RESULTS.md: signed D8 virtual loopback sends 37 and reads 42/99 (no OS socket); hidden Windows EGL + one persistent signed APK child + own synthetic input produced three guest-driven GLES frames. 441 release, fmt, all-targets Clippy. Dotmail accepted; do not resend.
- PHASE-6G-RESULTS.md: actual GLSL bytes from authenticated splits produced pinned red/cyan GLES frames; verified DEX sent 37 and read 42/99 via test-only private Windows TCP on ephemeral 127.0.0.1. 457 release and fmt/all-target Clippy. Dotmail accepted; do not resend.
- PHASE-7A-RESULTS.md: shared DEX scalar CFG executes D8 42/42/-17, 35/43/20 steps. Legacy adapter uses narrower profile; 3,245,729 snapshot differential cases and 478 release/fmt/all-target Clippy. Dotmail accepted; do not resend.
- PHASE-7B-RESULTS.md: common typed DEX Button runner handles two actual independently compiled branch forms; owned guest malloc/free executes through two PLTs in 22 ARM + 2 modeled steps. 492 release, fmt/all-target Clippy. Dotmail accepted; do not resend.
- PHASE-7C-RESULTS.md: signed/pinned Click+JNI same Activity, 42/99 provider controls and 29-step shared budget. MRS TPIDR_EL0 reads configured per-guest values; 505 release and all-target Clippy. PHASE-7D-RESULTS.md: unchanged APK and provider proves actual arguments 1/2 yield labels 8/9, 25-step late failure rolls back. 517 release and all-target Clippy. Both milestone emails accepted; do not resend.
- In progress: actual LLVM PT_TLS Variant I template proof (4 initialized bytes, 20 byte TLS memory span, TP offset32; real rows/ELF and metadata tests pass, Rust execution pending) and 4-session signed-click soak on the user's Windows. APK v3 design read-only. no Roblox run.
- Roblox has not run. Keep testing owned fixtures; never spoof or bypass app protection.

# Project checkpoint (2026-12-18)

Plan: PLAN.md; stricter Roblox compatibility target: TARGET-ROBLOX.md. The Windows project root is this directory. Continue in the same tree after checking which workers are active; do not redo work already verified.

## Verified milestones
- PHASE-1-RESULTS.md: ARM64 small subset, real emitted x86-64 execution and 600/600 matches against Unicorn; no APK at that stage.
- PHASE-2A-RESULTS.md: unsigned owned smoke APK actual DEX method returned 42; 56 release tests.
- PHASE-2B/2C reports: static ELF Win64 code, launcher manifest resolution, then checked interpreter execution of constructor and onCreate with typed minimal framework stubs. 73 and 91 tests.
- PHASE-2D-RESULTS.md: an owned launcher APK creates TextView; SVG guest content verified and independently changed by building a second fixture. 107 tests, not a full Android graphics pipeline.
- PHASE-3A-RESULTS.md: 142 tests, broader W/X/SP/NZCV/memory interpreter verified against two independent Unicorn fixtures and every budget prefix; static ELF PT_LOAD mapping. Expanded ops not yet covered by JIT at that milestone.
- Reports for the above work were sent to the owner's chosen mailbox (private delivery scope retained in the conversation), except where provider status was not yet confirmed; check send receipts rather than duplicate.

## Current branches
- Straight-line Win64 JIT for MOVZ and ADD/SUB immediate without flags across all 31 general registers, plus hybrid dispatcher fallback to the reference core for flags/flow/memory. No cache yet. Latest source and tests may be newer than this checkpoint.
- Metadata-only APK inventory CLI, no Roblox APK downloaded/examined: inspect DEX names, native ABIs, compressed member counts; safe tests use our own fixtures.
- Raw DEFLATE and ZIP method 8 reads are being added using owned variant fixtures; preserve legacy STORE zero-copy APIs, check CRC and caps, and smoke the same guest TextView through stored and compressed packages.

## Gate after current branches
1. Run cargo fmt --all -- --check, cargo clippy --offline --locked --all-targets -- -D warnings and cargo test --offline --locked --release --all-targets with all new modules and integration cases.
2. Record useful distinct milestone evidence and exact limitations; send only new tested milestones via the approved Dotmail scope.
3. Move toward one owned JNI fixture: bounded ELF shared-library export/relocation support and a tiny explicitly modeled JNI interface. General dynamic linking, further opcodes, permission isolation, graphics/network and meaningful soak tests will remain separate gates. Never try to work around Roblox checks.


Phase 7E–7F: 539 release tests passed; APK v3 integrity and Chrome loopback HTTP fixture verified. No official Chrome or Roblox execution. See PHASE-7E-7F-RESULTS.md.

Phase 7G: 548 Windows release tests passed. Signed D8 fixture completed HTTP over owned loopback for replies 42 and 99. See PHASE-7G-RESULTS.md.

## 2026-12-18 — resource Activity checkpoint (Windows)
- PHASE-7H-RESULTS.md: AAPT2 APK metadata and desktop frontend.
- PHASE-7I-RESULTS.md: signed guest Activity selected a non-manifest resource; A/B real pixel probes using host font rendering. 567 release tests, 0 ignored; formatting and Clippy clean.
- Append-only session journal: log-lam-viec.txt. Neither official Chrome Android nor Roblox has run on the runtime.

## 2026-12-18 — service and private-pipe checkpoint
- PHASE-7J-RESULTS.md: authenticated owned Service constructor and null onBind, true guest mix(int), native Windows process separation/disconnect/restart. 585 Windows release tests, clean fmt/Clippy. No Binder or app-UID claim.
- Next: a non-null local Binder/Parcel transaction and Activity-driven lifecycle/service binding with owned signed fixtures. Diagnostic host pipe is not a browser sandbox or a vendor-app launch.

## 2026-12-18 — Binder Activity proof
- PHASE-7K-RESULTS.md: actual owned signed Activity requests private bind; guest Service.onBind constructs a non-null modeled endpoint; typed Parcel authority and two separate Windows subprocess sessions proven. 604 release checks passed, zero ignored. Fresh, serial Clippy clean after opcode range formatting.
- Next: interpret signed EchoBinder.onTransact and real guest Parcel methods before attempting EchoConnection framework callback; do not equate current diagnostic host IPC with Android platform Binder or browser sandbox. Neither official Chrome Android nor Roblox has run.

## 2026-12-18 — real guest onTransact checkpoint
- PHASE-7L-RESULTS.md: unchanged signed APK executes actual EchoBinder.onTransact, typed Parcel calls and nested DEX helper, proving data and descriptor queries through separate verified paths. 618 Windows release tests, 0 ignored. Real private-pipe probes passed, runtime hash pinned, fmt and Clippy clean.
- Next: docs/BINDER-CALLBACK-CHECKPOINT.md, the unchanged EchoConnection callback and client roundTrip. No claim of Android kernel Binder, Chrome Android or Roblox.

## 2026-12-18 — guest-originated callback and Parcel lifecycle
- PHASE-7M-RESULTS.md: onServiceConnected in the signed APK itself initiates the actual client/server DEX transaction; lastReply follows guest iput; guest disconnect resets; typed catch/finally and cleanup of both leases proven. Two independent real Windows process runs, 0 bootstrap host input bytes. 635 release tests, 0 ignored, clean fmt and Clippy.
- Next: docs/RUNTIME-UI-NEXT.md integrates callback, real user interaction and guest-originated view/frame in a single owned fixture. No platform Binder/App UID claim. Official Chrome Android and Roblox not run.

## 2026-12-18 — one APK, guest callback through interactive display
- PHASE-7N-RESULTS.md: one signed owned APK drives onCreate, private service callback and actual attached Button click/render in one worker (0→43→44; disconnected click 3 and reconnected click 46). Three host EGL/GLES readbacks match 49,152 RGBA pixels. Windows viewer passes real protocol/controller and withdrawn widget smoke. 647 release tests, 0 ignored, fmt and all-targets Clippy clean.
- Next: broaden the framework/loader/runtime beyond the pinned test profile; see docs/OFFICIAL-APP-READINESS.md. This checkout contains 67 first-party com.example.* APKs and no official Chrome/Roblox APK. Neither vendor application was launched.

## 2026-12-18 — reusable portable DEX typed dispatch
- PHASE-7O-RESULTS.md: actual two independent signed single-DEX packages use one reusable class/method resolver, constructor chains and typed override/inheritance dispatch. Two 34-case JVM comparisons, four exact-fuel successes, 18 rejections; 662 full Windows release cases, 0 ignored; fmt and Clippy clean.
- docs/PORTABLE-DEX-NEXT.md: typed instance fields and broader ordinary lifecycle. Real external SKU still requires explicit authorization and legitimate acquisition; official Chrome Android and Roblox are not run.

## 2026-12-18 — typed field and generic manifest Activity gate
- PHASE-7P-RESULTS.md: reusable portable VM recognizes typed inherited/shadowed instance state and cold manifest-selected Activity lifecycle, preserving the same guest object before/after. 674 Windows release tests, fmt and Clippy clean, known signed pair validated.
- Third owned signed APK held back before freeze and precommitted by digest; two exact frozen-RLIB runs match independent JVM-stub result, four negative controls. Evidence in fixtures/portable_fields_blind. No authorized Android device comparison, no official Chrome/Roblox launch.
- Next: multi-DEX units and cross-unit class, method and field symbols while preserving the signed package boundary, then broader ordinary framework/lifecycle support.

## 2026-12-18 — same manifest Activity and typed objects across canonical DEX units
- PHASE-7Q-RESULTS.md: signed layouts swap exact DEX units, launcher origin changes from 1 to 2 while the same shared VM gives 59 in 31 DEX steps. Verified cross-unit constructor/virtual/static edges and int/ref fields. Signed duplicate definition rejected before output. 682 Windows release tests, zero ignored; format/Clippy clean.
- No pre-authorized Android reference running; see docs/ANDROID-REFERENCE-7Q.md. Next reversible shared framework work is docs/PORTABLE-ANDROID-VIEW-NEXT.md. Official Chrome and Roblox not run.


## 2026-12-18 - shared portable VM TextView and signed Android resources
- PHASE-7R-RESULTS.md: common VM uses guest DEX strings or AAPT2 resources to update the actual attached modeled TextView. Same A/B code in DEX 1 and DEX 2 gives identical expected results at 11 instructions; literal case takes 9. On the final binary, 15 no-frame refusals, three actual host GLES pbuffer readbacks (786,432 pixels), and 695/695 release tests. Format and strict all-target Clippy pass.
- Android reference not available under existing scope; Chrome Android and Roblox not run. Next: docs/PORTABLE-ANDROID-INPUT-NEXT.md; attach a real guest Button callback to the same reusable lifecycle and keep state through host inputs. No remote actions.
