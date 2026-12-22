# One optional LLVM COFF reproducibility recipe

This is a distinct experiment, not the normal runtime build. Wave 70 measured
24 differing metadata bytes in two ordinary MSVC builds of public Wave 68,
with matching code and imports. Wave 71 uses that same public source and the
same installed MSVC/SDK libraries on one hosted Windows x64 runner, but opts
into the toolchain's bundled `rust-lld.exe` using the
[Rust `lld-link` linker flavor](https://doc.rust-lang.org/rustc/codegen-options/index.html#linker-flavor).
Its installed COFF help must confirm two options before the test proceeds:

- LLVM COFF [`/Brepro`](https://github.com/llvm/llvm-project/blob/main/lld/COFF/Options.td)
  uses a content-derived PE timestamp; a nonzero value is not a wall-clock time.
- [`/PDBALTPATH`](https://learn.microsoft.com/en-us/cpp/build/reference/pdbaltpath-use-alternate-pdb-path)
  sets the recorded PDB pathname if debug information is produced. The default
  Release debug profile is otherwise untouched.

The only other opt-in is documented
[Rust source/target path remapping](https://doc.rust-lang.org/rustc/remap-source-paths.html).
The workflow hashes two whole untouched executables from clean checkouts.
It compares import metadata with the prior immutable ordinary MSVC receipt
and records the live modules actually observed after signed Settings boot.
Both matching outputs are smoked from unrelated spaced working directories
when the bytes match. No input APK is re-signed, no PE bytes or debug records
are edited after linking, no default linker changes, and no executable or
PDB is released. The result is about this installed toolchain and workflow,
not cross-machine or cross-version reproducibility, Android, or a visible UI.
