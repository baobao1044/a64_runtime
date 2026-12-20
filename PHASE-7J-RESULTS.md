# 7J — Private service declaration, guest lifecycle, and Windows process proof

Verified on the project Windows machine, 2026-12-18. Source and offline builder for the owned app: fixtures/private_service/. Independent process evidence: fixtures/private_service_process/windows-proof.json. This is **not** Android Binder/Parcel routing, an Android app sandbox, a Chrome renderer, or a Roblox launch.

AAPT2 compiled one exported Activity and one non-exported android.app.Service in the app-declared :worker process. AndroidManifest.bin, dump-xmltree.txt and classes-dex.txt are recorded separately. D8 classes.dex includes a real Service constructor, onBind(Intent):IBinder and a static mix(I)I with a real input register and two DEX instructions. The unsigned archive reproduced; Google apksig independently verified the test-signed v2 archive. No release signing key or vendor app is included.

The new bounded worker verifies the input signature/content and insists on the exact compiled-in first-party fixture digest before inspecting/executing it. Binary manifest lookup checks the Android namespace, framework resource IDs, types, exported=false and package-private process naming. Strict DEX lookups bind to the encoded class, actual Service superclass, prototypes and access flags. A small guest VM executes the constructor (with no-op modeled super) and onBind, which writes null and returns it. No Binder object was allocated or published. Separate diagnostic calls execute the actual guest static method with a supplied i32; there is no arbitrary dispatch or external network.

The host probe starts the checked release binary in independent, ordinary Windows processes and exchanges bounded frames on anonymous stdin/stdout pipes. No OS user/token sandbox is asserted. Key observations:
- Two live children with distinct OS process handles and PIDs. A independently returned 42 from 35; B returned 99 from 92 (DEX addition +7, exactly two guest instructions).
- An unexpected EOF terminated A without ending B. B continued its own sequence; a new child started with a fresh sequence and answered 35→42. Clean QUIT returned BYE and exit 0. All eight owned processes per full test were reaped.
- Without a signature, no READY event. Wrong signed input/tampered owned input rejected before READY in Rust tests. Unknown method, out-of-order sequence, out-of-range integer and oversized/unterminated input terminated without a result. Parent uses limits and never touches unrelated processes.
- Three complete host runs agreed modulo ephemeral PIDs. The 65th input byte and 33rd call are rejected by the worker; scalar i32 arithmetic wraps, wrong argument modes and short fuel are checked.

Reproduce:
    cargo fmt --all -- --check
    cargo test --offline --locked --release --quiet
    cargo clippy --offline --locked --all-targets -- -D warnings
    cargo build --offline --locked --release --bin a64_runtime
    py -3 -B fixtures/private_service_process/probe.py

Combined Windows release: **585 passed, 0 ignored, 41 result groups**; rustfmt and all-targets Clippy clean. The signed fixture SHA-256 is 379ed615c79218b0fe614db2bafe3b72660faf4ef0308c4a20521c619f1bf0ed.

Next high-value gate: stop substituting diagnostic stdio for the Android contract. Use a first-party signed Activity and a genuinely non-null owned Binder endpoint; require lifecycle delivery, typed Parcel request/response, reject unauthorized handle use, and observe disconnect/reconnect. Separately support ordinary app storage/permission domains before drawing browser-sandbox conclusions. Do not unlock or impersonate hardware to pass a target. Actual unchanged vendor packages (and allowed environment for any game session) still required. Neither official Chrome nor Roblox has been launched.
