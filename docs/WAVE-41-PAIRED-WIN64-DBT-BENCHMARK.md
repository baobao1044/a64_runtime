# Same-host Win64 DBT comparison

Compare public Wave 16 (`f5b48c5941ed784f7ba502e580c5e4ef41696bca`)
and public Wave 37 (`855f1635e6dfe4f0f1d2b6f3bde434d68b85e232`).
The workflow checks the exact source revisions and the same benchmark
blob `6302dd25fac7bc1d6fb1ebeb07d158bbe4150dc8` in both. The original
`examples/block_bench.rs` is never changed. The benchmark does not use
an APK or model real application frame rates.

## Reproduce

In each exact checkout on the same x64 Windows machine, use the same
Release toolchain:
```powershell
cargo +1.100.1-x86_64-pc-windows-msvc build --offline --locked --release --lib --example block_bench
```
The workflow uses the clean libraries for an untimed independent
oracle. The loop updates its sum 200 times by its prior sum XOR the
descending input. The expected wrapped result is
`X0=0x54a4aa54aa525529`, final store `0xaa52552a55292a94`,
PC `0x30000`, and 1,203 retired guest instructions. The separate
Win64 witness requires native entries and no interpreted guest steps.
It checks that cold compilation generates links.

Run the two already-built executables sequentially from this branch:
```powershell
python -B scripts/wave41-dbt/compare.py --baseline path/to/baseline/block_bench.exe --candidate path/to/candidate/block_bench.exe --out proof --pairs 12
```

The collector drops one separate warm-up process per revision and
alternates process order for 12 paired measurements. The focused
200-trip arithmetic/memory loop reports warm chained DBT and a
reference interpreter. The other workload uses a 64-instruction
arithmetic block to distinguish interpretation, compile-per-call, warm
cache and cold/warm 512-block cache population. The workloads are
not exchangeable, and the timed rows include harness setup/dispatch
work. `extended_512_cold` is cold block-cache population, not cold
OS/application startup. The cached loop is warm *within* one process;
the process pairing does not measure cache persistence across launches.
The original harness always times reference then DBT for each inner
loop repeat.

Read the raw process outputs and `comparison.json`: compare median,
median absolute deviation, min/max, and whether the delta persists in
both pair orders. A hosted VM result is a check for obvious repeatable
differences on that runner, not a CPU-pinned benchmark, performance
requirement, or an attribution to any particular commit. A single VM
run cannot qualify external hardware. Linux can check the oracle via
the portable interpreter but cannot run the Win64 benchmark.
