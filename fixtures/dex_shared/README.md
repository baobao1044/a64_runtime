# Genuine D8 integer control-flow variants

`decoder-variants.apk` is an unsigned, owned fixture with one binary manifest (`com.example.dexshared`, no launcher or permissions) and the unmodified `classes.dex` from javac and Google D8 8.3.37. It contains three public static `()I` methods on `Lcom/example/dexshared/Branches;`. The separate JVM oracle is not packaged.

| Method | JVM result | DEX method ID | Code offset | Registers | Code units | Executed instructions | Return PC |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `countUp` | 42 | 3 | 368 | 3 | 11 | 35 | 10 |
| `countDown` | 42 | 2 | 316 | 4 | 17 | 43 | 16 |
| `control` | -17 | 1 | 260 | 2 | 19 | 20 | 18 |

`countUp` accumulates seven six times using a forward two-register `if-ge` and a backward `goto` from PC 9 to PC 2, reloading the loop limit on each visit. `countDown` uses a four-register decrement loop, separately accumulates six odd terms and a correction, and has ordinary `if-eqz`/`add-int/2addr` operations in different PC slots. Both reach 42 with distinct real register and branch layouts. `control` uses a shorter loop followed by `if-ne`, taking the arithmetic -17 path rather than its 99 alternative. The independent PC counts include the return instruction and are not wall-clock timings.

```powershell
python fixtures/dex_shared/build_fixture.py --jdk 'C:\path\to\jdk' --d8 'C:\temp\r8lib.jar' --out "$env:TEMP\owned-dex-shared-rebuild" --compare fixtures/dex_shared
python fixtures/dex_shared/verify.py
python fixtures/dex_shared/verify.py --json
```

The build uses an existing local JDK and a pinned official D8 JAR with no installation/download. `verify.py` uses Androguard 3.3.5 to read the real instruction PCs and method entries; a separate bounded textual oracle interprets the decoded control flow and compares results to the JVM. `--json` generates the disassembly and executed PC traces saved in `disassembly.json`. Optional `--runtime target/release/a64_runtime.exe` compares the actual Rust `apk-dex` entry point once its decoder supports the necessary opcodes. This fixture is not a signed package or an Android app run.
