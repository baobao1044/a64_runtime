# Phase 7K — Owned Activity bind and typed Binder/Parcel model

Checks ran on the project's Windows machine. This is a bounded Rust Android-framework model, not kernel Binder, app-UID isolation, a deployed Android system, or a browser sandbox.

## Actual APK and guest instructions

- AAPT2 and D8 compiled the first-party fixture in `fixtures/binder_activity/`. Google apksig verified the v2-only signed archive with zero warnings; the unsigned build reproduced byte-for-byte. Both contain identical manifest/DEX/resources before signing. Signed SHA-256: `faf9d1f39b9eb560a5ea1519312b8b079984b041b868c0d7db3c9e4829a89177`.
- The authenticated manifest declares `MainActivity` and non-exported `EchoService` with `:worker`. Only the exact owned, signed bytes are accepted by this test command; a valid signature alone is not trusted.
- The guest VM executes the compiled launcher constructor and Activity onCreate, including constructing the actual typed Intent targeting the actual guest Service, constructing a verified ServiceConnection, and calling the resolved virtual `bindService(..., 1)`. This models successful request enqueue, not Android callback delivery.
- The VM then executes the Service constructor and onBind; onBind constructs and returns a non-null modeled guest EchoBinder backed by its actual DEX constructor (including the checked Binder superclass invocation, modeled as a no-op). No user-provided string authorizes a caller or supplies a handle.

## Request/reply and test evidence

- The broker validates the authenticated runtime's package policy, session capability and generation, transaction code, interface token, and exact typed i32 framing before dispatch. It executes actual D8-compiled `EchoBinder.mix(I)I` from the same signed APK. Reply is encoded and decoded as a typed i32. This is a local test wire format, not Android Parcel wire interoperability.
- Unit tests reject forged or cross-session handles, old generations after disconnect/rebind, the wrong caller, missing/wrong token, wrong type/code and trailing/overlength data before any guest helper dispatch.
- Two independent Windows probe runs each launched two real concurrent child processes with separate private pipes, used correct input-dependent results (35→42, 92→99), rejected bad or missing tokens and invalid code, observed one child reject calls while the other continued, then reconnected the first child and checked i32 wraparound. Unexpected pipe EOF ended one process nonzero; a replacement began its own sequence. Six malformed flows and the unsigned archive were refused. All subprocesses reaped. Evidence: `fixtures/binder_activity_process/windows-proof.json`.
- This is host-side cross-process **test isolation** (each worker models its own Activity and Service). No automatic remote Android process start, kernel Binder, framework security isolation, `onServiceConnected`, Java `onTransact` or Java Parcel guest op execution is asserted. The Java `onTransact` source normally calls the same helper, but outside this milestone it is not itself executed by the Rust model.

Run from the project root:

    cargo fmt --all -- --check
    cargo test --offline --locked --release --quiet
    cargo clippy --offline --locked --all-targets -- -D warnings
    cargo build --offline --locked --release --bin a64_runtime
    py -3 -B fixtures/binder_activity_process/probe.py

Full combined Windows release: **604 tests passed, 0 ignored, 41 result groups**; formatting and all-targets Clippy checked. The final serial rerun after an equivalent opcode range cleanup also passed all 604 tests (41 groups, zero ignored). The probe was rerun against that final release binary and the saved evidence was refreshed. Running one build job avoided Windows commit pressure without changing machine settings.

**Next:** execute the real authenticated `EchoBinder.onTransact` success path against typed modeled guest Parcel registers with precise fuel and invalid-call behavior, replacing the test dispatch shortcut; then execute `EchoConnection.onServiceConnected` and its ordinary Parcel sequence or explicitly report the unsupported op. An emulator smoke test should initiate the full sequence from guest lifecycle and expose results in the controllable desktop window. Keep vendor acceptance independent: unchanged official Chrome Android and Roblox still not run. Missing legitimately acquired package sets and a vendor-permitted game environment remain hard gates. No security feature is disabled to pursue either target.


## Resume cue for the next agent

The actual onTransact dispatch starts at code unit 0x13 for the transaction-1 path in classes-dex.txt. At 0x13 enforceInterface must consume the interface token on the request Parcel; 0x16 readInt must read the same Parcel and write a pending result; 0x19 moves that result into v4; reply writeNoException uses v6 at 0x1a; mix is invoked at 0x1d with v4; 0x20 transfers the pending guest result and 0x21 writes it to the reply. At 0x24 return the actual guest Boolean. The authenticated stub must keep ownership of request/reply separate, respect fuel and fail closed on wrong payload/unsupported calls. Prefer the existing DEX structural decoder and exact bound IDs, not hardcoded bytecode PCs in implementation. Use a negative case that mutates routing or register identity and never publishes a successful reply. Open transactions are deliberately not exposed.
