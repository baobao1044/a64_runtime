# Windows x64 Settings demo ZIP

Wave 24 packages the exact [Wave 23 candidate source](https://github.com/baobao1044/a64_runtime/tree/f2d132d315034b1065d145135126adac650500cf)
as a temporary Actions artifact, not a release. The only payload is a
Windows x64 Release executable, the Settings frontend and its two scoped
smokes, and instructions. There is no Android system image, SDK, DLL,
signing material, or APK in the ZIP.

Open the branch's [demo workflow](https://github.com/baobao1044/a64_runtime/actions/workflows/a64-wave-24-windows-demo.yml).
Use a run where **both** package and verification jobs passed, and download
`a64-runtime-wave23-windows-x64-demo.zip` from its Artifacts section. The
verification job's Summary reports the ZIP SHA-256. GitHub Actions artifact
downloads are time-limited and may require a GitHub sign-in.

Open `START-HERE.txt` after extraction. The package needs Windows x64 and
64-bit Python 3.10 or newer with Tkinter; there are no pip dependencies.
The separately downloaded [original Settings APK](https://github.com/baobao1044/a64_runtime/actions/runs/50858470631/artifacts/17462832469)
must be exactly 10,359 bytes with SHA-256
`0aaed041ef79486c8eb000faa1540dcb685ac2dc7012af878cbc4190ec415dd9`.
Neither the runner nor the user needs to rebuild or re-sign it. The ZIP is
just the Settings demo even though the preserved frontend lists other
samples. `PROVENANCE.json` records the exact source and build run, the
Rust toolchain, executable imports, and each payload checksum.

Verification uses a separate Windows runner and re-downloads the exact
ZIP. It verifies its external SHA-256, exact member set, member hashes and
original pinned frontend files, then launches from a fresh path with spaces.
The bundled command-line worker and actual withdrawn Tk callbacks exercise
the unchanged signed APK from outside the ZIP. This does not prove desktop
visibility, consumer machine setup, Android-device running, or support for
other APKs.
