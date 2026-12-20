# Phase 7O — Bounded portable multi-class DEX

The prior linked DEX slice handled straight-line public static no-argument int methods, while fuller launcher phases used a fixed fixture profile. The new reusable program reads real class declarations, method owners/prototypes, and DEX-local IDs, then executes typed ordinary cross-class calls without a fixture class name in the interpreter. The test CLI intentionally authenticates and pins the two specific owned APKs and selects their entry; that safety boundary is separate from the reusable VM's method resolution.

- Alpha (owned Java/D8): input sign selects a real Times or Plus allocation. One actual call-site references Transform.apply; the runtime selects the actual subclass override. Times calls its signed DEX static helper with a typed int. Negative and nonnegative requests take 16 and 12 guest instructions, respectively.
- Beta (independent owned package/classes): a real three-level Tip/Middle/Root constructor chain. The actual call-site refers to Root.score, the receiver is Tip, and its inherited implementation is Middle.score. It calls a different class's static Arithmetic.combine with two typed int parameters. Inputs below 3 and inputs at/above 3 take 21 and 20 guest instructions.
- Ordinary signed int wraparound, bounded loops/calls, fresh object and actual parent constructor before use, typed registers and one shared fuel budget; no host addresses or fallback computation. Alpha's explicit external Math.abs control returns an unsupported diagnostic with the exact target, opcode and guest PC, not a JVM result in disguise.
- Both unsigned packages reproduced. Google apksig verified both v2 test signatures; negative changed-signature, wrong owned file and unsigned cases are rejected before executing. The standalone JVM runner recompiles the pinned Java source, runs the same inputs in OpenJDK and checks the actual signed DEX code-item paths independently of the runtime.
- Two full release probe runs each matched 34 JVM value pairs and actual constructor/static/virtual traces, four exact fuel successes and 18 negative controls. Running one instruction short prints no successful dispatch evidence or value. Evidence JSON records binary SHA-256 77227b71f5ecdd20459a491dbf40779a9d607d7e6176f0b8b0b9aff6c4e70454 and all subprocesses completed.

**662 Windows release tests passed, 0 ignored, 41 groups.** Full formatting and all-target Clippy passed in a serial Windows run after reconnect. The durable final QA record is fixtures/portable_dex_process/qa-windows.txt. Recorded release SHA matches both Windows proof runs. The previous 7N controls remain part of the full suite.

Reproduction (from the root):
    cargo fmt --all -- --check
    cargo test --offline --locked --release -j 1 --quiet -- --test-threads=1
    cargo clippy --offline --locked -j 1 --all-targets -- -D warnings
    cargo build --offline --locked -j 1 --release --bin a64_runtime
    py -3 -B fixtures/portable_dex_process/probe.py

This isn't ART or a generic APK launcher: the reusable slice currently handles one DEX, no fields/class initializers, no general Android lifecycle/services or native linkage, and only a narrow typed instruction and call profile. Its test CLI doesn't run any other SKU. Next add typed instance fields and reuse the core for real independently authored Android lifecycle rather than another fixed-output profile. Actual official Chrome Android/Roblox remain NOT RUN; external APK authority and an appropriate vendor-permitted test environment must be established explicitly and no protection may be bypassed.


See docs/PORTABLE-DEX-NEXT.md for the recommended typed instance field and Android lifecycle acceptance plan.
