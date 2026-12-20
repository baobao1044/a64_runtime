# Owned APK controls for the headless graphics bridge

All five unsigned APKs have the same binary manifest (`com.example.glesfixture`), no launcher, no permissions, no native libraries and no service calls. Each packages the unmodified DEX035 output of javac and Google D8 for the same source class `Lcom/example/glesfixture/Control;`. Only the return literal in `public static int frameWord()` is varied:

| APK | Word | Intended bridge test |
| --- | ---: | --- |
| `frame-0.apk` | 0 | baseline |
| `frame-1.apk` | 1 | palette |
| `frame-2.apk` | 2 | cut |
| `frame-3.apk` | 3 | palette and cut |
| `frame-4.apk` | 4 | reject invalid control word |

Word 4 is a valid APK and valid bytecode. Rejecting it is the graphics bridge's responsibility; the normal integer DEX runner should return 4. These fixtures contain no GLES calls or shader source and do not themselves render graphics or prove Android app compatibility.

## Reproduce

`build_fixture.py` expects Python 3.8+, a JDK with `javac --release 8`, and a local copy of Google's official [D8 8.3.37 jar](https://storage.googleapis.com/r8-releases/raw/8.3.37/r8lib.jar) with pinned SHA-256. It never downloads anything. The JVM oracle independently executes all five Java versions; `--runtime` executes their D8 output using the given Rust CLI. The oracle is not packaged.

```powershell
python fixtures/gles_control/build_fixture.py --jdk 'C:\path\to\jdk' --d8 'C:\path\to\r8lib.jar' --out "$env:TEMP\gles-control-rebuild" --compare fixtures/gles_control --runtime target/release/a64_runtime.exe
python fixtures/gles_control/verify.py
```

`verify.py` needs a separately available Androguard 3.3.5 and checks exact manifest identity, absence of launcher/permissions, APK and DEX hashes, and the genuine D8 `const/4; return` sequence for each input. `provenance.json` records file hashes and JVM/Rust CLI returns.
