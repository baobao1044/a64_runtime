# Windows Release reproducibility gate

The Wave 70 driver checks out public Wave 68
`53591696a40c588cbf7dddcb3b4fafc377e5f5a1` twice under different fresh
source paths on one hosted Windows x64 runner. Both normal builds use the
same preinstalled MSVC toolset, locked Cargo inputs, and Rust 1.100.1. Each
Release target directory is fresh. The driver records whole executable sizes
and SHA-256 hashes before running a smoke. PE metadata compares static import
DLL lists, ordinary section bytes, and debug metadata independently; raw
timestamp fields are not assumed to be wall-clock timestamps when the
[PE debug information](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format/)
says otherwise.

If ordinary builds differ, a separate opt-in pair uses
[Rust path remapping](https://doc.rust-lang.org/rustc/remap-source-paths.html)
and [MSVC `/PDBALTPATH`](https://learn.microsoft.com/en-us/cpp/build/reference/pdbaltpath-use-alternate-pdb-path).
These flags do not change defaults, remove or rewrite any binary data
after linking, or guarantee cross-machine reproducibility. Files in each
pair are compared exactly as built. The test records any remaining raw
differences instead of attributing them to ordinary linker variance without
evidence.

One resulting executable is used in the real original signed Settings
adapter smoke. Both workers actually start from a fresh unrelated working
directory with spaces. The test records only module basenames observed in
the live owned processes and their exact image match, using the ordinary
[PowerShell process API](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/get-process).
This is distinct from static imports, and is not a visible GUI, Android,
package, installer or demo qualification. No binaries, PDBs or APKs are
uploaded.
