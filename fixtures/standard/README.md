# First-party Java → D8 → APK interoperability smoke test

This is a small, unsigned test input for static DEX method execution. Its DEX is the **unmodified output of Google's D8 compiler**, not bytes assembled by the Rust runtime or generator. The binary manifest and deterministic ZIP wrapper are supplied by our Python packager, not by Android Studio/aapt. No third-party app, Google services, Android system image, permissions, signing credentials or external SDK installation is involved. It has no launcher Activity.

From the project root (PowerShell, with the release executable built):

~~~powershell
target/release/a64_runtime.exe apk-manifest fixtures/standard/standard-smoke.apk
target/release/a64_runtime.exe apk-dex fixtures/standard/standard-smoke.apk 'Lcom/example/standard/Smoke;' answer
target/release/a64_runtime.exe apk-dex fixtures/standard/standard-smoke.apk 'Lcom/example/standard/Smoke;' control
~~~

Expected: package `com.example.standard`, no launcher; returned values **42** and **−17** respectively. The second value distinguishes these calls from a hard-coded smoke success. This proves static method lookup and execution of D8-emitted `const/16; return`, not functional coverage of the emitted constructor, Java libraries, Android lifecycle, native execution or any commercial app.

## Rebuild

Prerequisites: Python 3.8+, JDK with `javac --release 8`, and Google's official [R8/D8 8.3.37 jar](https://storage.googleapis.com/r8-releases/raw/8.3.37/r8lib.jar) (developer's [documented releases](https://r8.googlesource.com/r8/+/refs/tags/8.3.37)). This is a build-only tool, not bundled in the fixture or runtime. Its SHA-256 is pinned and enforced by the script. No component is downloaded by the rebuild.

~~~powershell
python fixtures/standard/build_fixture.py --jdk 'C:\path\to\jdk' --d8 'C:\path\to\r8lib.jar' --runtime target/release/a64_runtime.exe
~~~

The script runs javac against the checked-in source, compiles a separate JVM oracle, runs it, runs D8 with `--release --min-api 21` on **only Smoke.class**, checks the resulting DEX035 header SHA-1 and Adler32, packages the APK, and optionally checks both guest results against the JVM. All intermediate files are temporary. `provenance.json` records tool and artifact hashes and the observed outputs from the reference run on Windows. Two separate builds produced an identical 1,138-byte archive with SHA-256 `064cc1dcb44570f4a331ec2587cf0fe46491332031be2b159cccdfb058ff6d52`.

Independent inspection using Androguard 3.3.5 validated the binary manifest, package name and absence of launcher; both test methods disassembled to `const/16 v0, <literal>; return v0`. Only these static methods were executed; the normal Java constructor emitted by the compiler was not.
