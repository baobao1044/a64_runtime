# Wave 23 owned compatibility candidate

This branch combines the exact Wave 18 desktop frontend
(`ace666b60f70e4eea77642e896e25305b3474c23`) with the exact Wave 22
runtime (`8c1e591fbbe3ebbd6a0e491f04abf5eccdb7675c`). No runtime or
frontend implementation file changes relative to those respective parents.
It is not a release or a claim of general Android compatibility.

The branch-only workflow independently checks the full Windows x64 Release
library suite, the owned guest pthread/local-exec TLS probes on Windows and
Linux, and the same original signed Settings APK through the **integrated**
Windows worker. Frontend evidence distinguishes actual headless worker
results, real Tk callbacks in a withdrawn window, and a visible desktop
(which is not part of the run). Linux adapter tests are portable unit
controls, not Windows CNG APK verification. The Wave 22 pthread bridge
still runs child code synchronously; this does not add parallel Android
guest scheduling.

## Re-run on Windows x64

Build the Release executable in the checkout root, then point the frontend
to the exact original 10,359-byte `settings-summary.apk` from
[run 50858470631, artifact 17462832469](https://github.com/baobao1044/a64_runtime/actions/runs/50858470631/artifacts/17462832469)
(SHA-256 `0aaed041ef79486c8eb000faa1540dcb685ac2dc7012af878cbc4190ec415dd9`):

    cargo +1.100.1-x86_64-pc-windows-msvc build --offline --locked --release --bin a64_runtime
    py -3 -B runtime_frontend/window.py --settings-apk C:\path\to\settings-summary.apk

Select **Settings / Summary**, then **Mở phiên**. See the
[guest TLS scope and replay](OWNED-COOPERATIVE-PTHREAD-TLS.md) for the
other half of the candidate. No APK needs to be rebuilt or re-signed.
