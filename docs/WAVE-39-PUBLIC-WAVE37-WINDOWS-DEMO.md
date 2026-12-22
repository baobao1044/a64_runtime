# Wave 37 exact-source Windows Settings demo and runtime checks

Wave 39 builds and tests the already public Wave 37 revision
[`855f1635e6dfe4f0f1d2b6f3bde434d68b85e232`](https://github.com/baobao1044/a64_runtime/tree/855f1635e6dfe4f0f1d2b6f3bde434d68b85e232).
There are no runtime or owned fixture source changes. This is branch-only
GitHub Actions evidence, not a GitHub release or an APK update.

The raw CI demo ZIP contains one Windows x64 executable from the pinned
source, six allowlisted frontend/test Python modules from that same Git
tree, start instructions, per-member checksums, and the build manifest.
It does not bundle any APK, DLL, Python installer, Android SDK, or system
image. The unchanged [original Settings APK](https://github.com/baobao1044/a64_runtime/actions/runs/50858470631/artifacts/17462832469)
is required separately and has its own retention deadline. Use the
workflow's raw ZIP artifact digest and evidence receipt for the exact
checksum and provenance. A future rebuild need not be byte-identical.

A fresh hosted Windows runner independently re-downloads the ZIP and
checks its digest, allowed members, extracted bytes, source provenance,
and executable imports. It launches the CLI with a spaced extraction path
and an unrelated working directory; the separately pinned signed APK is
outside the bundle. The real adapter and withdrawn Python/Tk widget
callbacks check Settings 0→1→2→Summary 2→Back to 2→3→Summary 3 plus stale
callback rejection and cold 0. Verification pins the selected CPython x64
for each run; Python 3.10 is a compatibility check, not a recommendation
to install it. No visible desktop, Windows client version floor, or Android
device is asserted.

The full Release libraries on Windows x64 and Linux x64 run at exact Wave
37, not a historical comparator. The existing cooperative pthread/PT_TLS
probe verifies guest child/TID/TLS cleanup, sibling/nested isolation and
its scoped Windows native versus Linux fallback counters. The existing
software EGL/GLES probe tests the current runtime with the same owned
ARM64 ELF as the historical Wave 29 texture comparator and reruns its
ClearColor, float ABI, and pbuffer controls on the current checkout. It
does not prove Android OS scheduling, ANGLE, a native graphics driver,
or visible rendering.

Pocket Rally does not boot on Wave 37. The separate, unchanged Pocket
Rally APK's last confirmed stop is the DEX constructor signature. This
ZIP and Windows proof are for Settings only.
