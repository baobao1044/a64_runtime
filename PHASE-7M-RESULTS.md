# Phase 7M — A signed APK's own callback starts its Binder-model transaction

Windows x64, first-party signed and unchanged fixture in `fixtures/binder_activity/`. Run within the narrow Rust Android-feature model. No Android OS Binder, App UID model, vendor apps, external program network, or system setting changes.

## Guest-originated path and failure semantics

The runtime validates the exact built-in first-party bytes and existing APK v2 signature, interprets the Activity's checked bind request and Service's checked non-null guest endpoint, then delivers the modeled connection to the **actual D8-compiled EchoConnection.onServiceConnected callback**. There is no 35 hardcoded into the normal Windows worker: the guest's const/16 writes 35, then the guest calls its own roundTrip helper. That helper creates two separately typed modeled Parcel leases, supplies the interface token and its register value, executes the actual five-register DEX invoke-interface instruction with a scoped capability, and enters the already verified onTransact VM. The guest reads its actual typed reply, recycles both leases once, and only the guest callback's checked iput plus valid return commits lastReply=42. A separate call with an alternative input returns the guest-computed result without changing lastReply. The previous host-initiated transaction is not substituted for this callback.

Real DEX code-item try items and encoded handler offsets/types are parsed, including the shared catch-all at code unit 46 and RemoteException handler at code unit 9. The positive client helper executes 18 instructions, the connected callback five, and disconnected callback three to clear the field. The diagnostic FAULT command uses a deliberate local unhandled response only after host authority for the private request is checked. The guest's real false branch allocates/throws RemoteException, its actual catch-all/finally runs both recycle instructions (reply then request) and rethrows; the actual typed catch in onServiceConnected constructs and throws IllegalStateException. The scratch object publishes no field and a concurrent normal connection retains the original reply. Focused tests separately drive a modeled endpoint RemoteException through the encoded finally (rather than the false branch). No live transport failure or general exception VM is asserted.

## Independently checked Windows evidence

The stand-alone fixture oracle pins unchanged signed APK and D8 listing, verifies actual code-item bytes/lengths, decoded instruction PC sequences and DEX try ranges. The process probe uses distinct ordinary Windows child processes with private pipe handles (both callbacks finish after zero host input bytes), proves each local connection state, signed i32 behavior, guest field disconnect/reset and reconnect/refill, and observes abnormal EOF/cleanup. Unsigned and disposable one-byte callback mutation cannot reach READY. Process tests intentionally never use a company app or Android service manager. Proof and exact build SHA are kept in `fixtures/binder_callback_process/windows-proof.json`.

    cargo fmt --all -- --check
    cargo test --offline --locked --release -j 1 --quiet -- --test-threads=1
    cargo clippy --offline --locked -j 1 --all-targets -- -D warnings
    cargo build --offline --locked --release -j 1 --bin a64_runtime
    py -3 -B fixtures/binder_callback_process/oracle.py
    py -3 -B fixtures/binder_callback_process/probe.py

Windows final: **635 release tests, 0 ignored, 41 result groups**, formatting and all-targets Clippy clean. All test subprocesses reaped. Four native children covered DEX metadata, roundTrip, connection callbacks and independent process proof. No authorized official Chrome/Roblox APK was launched. Binder/Parcel references, private capabilities and exception objects are narrow Rust models, not general ART, Android UID isolation, kernel Binder, or an official app renderer.

## Next checkpoint

Next, combine previously isolated paths in the same ordinary guest app (see docs/RUNTIME-UI-NEXT.md): build a first-party signed Activity with a real lifecycle, private service callback and actual guest-selected UI assembly in one APK; verify a rendered frame and user input, and show the same status in the Windows controller without host guessing. This exercises the next concrete guest object/framework boundary and user-visible UI. Continue toward general typed DEX and framework behavior; the official Chrome and Roblox gates remain separate and require legitimate packages and a vendor-permitted test environment.

