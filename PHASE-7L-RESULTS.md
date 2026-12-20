# Phase 7L — Executed the owned signed APK's EchoBinder.onTransact

Windows x64, working directory on drive D. The owned fixture and its v2 test signature are unchanged from 7K; the input hash matches fixtures/binder_activity/provenance.json. This is a Rust guest framework model and local Windows pipes, not Android kernel Binder, Android wire Parcel, a real Android browser sandbox, or vendor-app launch.

## What changed

The fixed owned worker previously called EchoBinder.mix(I)I directly from the modeled broker. It now validates its per-session capability and a bounded typed request envelope, then enters the actual D8 EchoBinder.onTransact method. The VM decodes real branches, registers, exact same-DEX method/prototype references and input/output Parcel receivers. The guest executes enforceInterface, readInt, writeNoException, invokes the actual compiled mix(I)I, writes its real result, and returns its Boolean. A write is staged and cannot leave the process unless the returned true corresponds to a complete typed reply.

Missing/wrong tokens are preserved as typed values up to guest enforceInterface rather than accepted or decided by an application-label check. The code-1 path executes 13 outer DEX instruction PCs, plus two nested guest instructions in mix (15 guest instructions total). Unsupported codes execute the 8-instruction fallback body with a modeled parent returning false, no reply. An empty descriptor request executes a separate 6-instruction branch and returns the checked guest literal. Stale or cross-session authority cannot reach any guest branch.

## Independent Windows evidence

The stand-alone oracle pins the signed APK, packaged DEX and D8 listing; it confirms the specified code-unit sequence at the DEX offsets and traverses raw conditional branch offsets, independently of the Rust VM. The optional trace CLI reports actual executed PCs after a committed reply. The ordinary CLI produces the original one-line reply. The proof runs the real release executable and records SHA-256 and observed streams in fixtures/binder_on_transact_process/windows-proof.json.

- MIX trace: 0,3,5,6,c,13,16,19,1a,1d,20,21,24.
- Interface query trace: 0,3,5,6,8,b.
- Two simultaneous Windows processes use separate pipes and capabilities with independently computed outputs, including signed i32 wraparound; disconnect, reconnect and cleanup remain checked.
- Wrong/missing interface, unsupported code and a descriptor request with a data payload publish no successful reply or trace. Unsigned and deliberately changed local test copies fail before READY. Rejected, truncated, wrong-typed or incomplete transactions cannot publish a staged reply.
- Direct mutation/fuel tests bind the observed output to actual code instructions and typed register/Parcel behavior. A wrong method, wrong register, invalid branch or insufficient fuel cannot substitute a successful return.

Run from the project root (single build job to avoid Windows commit pressure):

    cargo fmt --all -- --check
    cargo test --offline --locked --release -j 1 --quiet -- --test-threads=1
    cargo clippy --offline --locked -j 1 --all-targets -- -D warnings
    cargo build --offline --locked --release -j 1 --bin a64_runtime
    py -3 -B fixtures/binder_on_transact_process/oracle.py
    py -3 -B fixtures/binder_on_transact_process/probe.py

Windows verification: 618 release tests passed, 0 ignored, 41 groups; formatting, Clippy and real process tests checked. No executable workers left live.

## Next checkpoint

The guest EchoConnection.onServiceConnected callback is not executed in this milestone. It contains a proper checked RemoteException catch; its roundTrip helper uses real invoke-interface, two guest Parcel leases, finally/recycle and a typed lastReply field. Support the actual guest success path, then real exception edges and cleanup (rather than modifying the fixture to avoid normal Android behavior). Defer full browser sandbox claims. Official Chrome Android and Roblox are still not launched; legitimate input and allowed test environment remain required.

