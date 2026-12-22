# Replay the exact Windows demo ZIP on Python 3.10

Use the original [Wave 24 demo ZIP](https://github.com/baobao1044/a64_runtime/actions/runs/50943390691/artifacts/17497849385)
and the separate [original owned AGP APK](https://github.com/baobao1044/a64_runtime/actions/runs/50858470631/artifacts/17462832469).
This branch never rebuilds, re-signs, uploads, or edits either input. The APK
artifact expires **2027-01-20 17:31 UTC**; then an unchanged copy from the
project owner is needed. Verify the exact APK and ZIP digests below.

| Input | Bytes | SHA-256 |
|---|---:|---|
| Wave 24 Windows x64 ZIP | 1,248,442 | e92e54cdccae6e64a82aca9a2df5f5a13ca029270c159946e4f6936e7d731741 |
| Original Settings APK | 10,359 | 0aaed041ef79486c8eb000faa1540dcb685ac2dc7012af878cbc4190ec415dd9 |

The branch workflow installs **CPython 3.10.11 x64** using the [pinned official
setup-python action](https://github.com/actions/setup-python/releases/tag/v7.1.0).
This is the last 3.10 release with an official [Windows installer](https://www.python.org/downloads/release/python-31011/).
It is end-of-life; use a currently supported full CPython installation with
[Tkinter](https://docs.python.org/3/library/tkinter.html) for everyday use.
This one temporary hosted test checks the advertised compatibility floor,
not continued Python security support or every 3.10 patch. The
[Wave 24 receipt](https://github.com/baobao1044/a64_runtime/actions/runs/50943390691/job/157265505255)
tested the exact same bytes with CPython 3.15.3 x64 and Tcl 9.0.5 / Tk 9.0.

The replay uses the actual selected interpreter for the CLI and both GUI
probes, not a possible unrelated installation chosen by a generic launcher.
It checks the raw ZIP, all members and the original APK, then runs from
extracted paths with spaces and an unrelated working directory. There is
no demo installer: extract the ZIP and follow START-HERE.txt. Actual
withdrawn Tk callbacks are verified separately from visible desktop use,
which this workflow does not test. There is no Android device execution.

The executable has a direct Windows PE import of VCRUNTIME140.dll.
The ZIP does not redistribute DLLs. The receipt records whether the hosted
runner already has the DLL in its system directory and whether the CLI
started; it does not remove system dependencies or test a host without the
DLL. If Windows reports a missing runtime DLL, use
[Microsoft's official x64 Visual C++ Redistributable](https://learn.microsoft.com/en-us/cpp/windows/latest-supported-vc-redist).
