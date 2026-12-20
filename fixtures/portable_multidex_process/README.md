# Phase 7Q: signed multi-DEX Activity proof

Run offline on the configured Windows project host:

    py -3 -B fixtures/portable_multidex_process/probe.py --static-only
    py -3 -B fixtures/portable_multidex_process/probe.py --save

The static pass reads the pinned APKs and actual ZIP/DEX tables and rebuilds the source under the pinned local Temurin JDK using minimal Activity/Bundle stubs. It also independently runs cached AAPT2 to check the binary manifest and Google apksig to verify all three signatures, including the intentional duplicate class control. The second pass requires the final Windows release runtime and saves windows-proof.json only when all assertions pass. Drop --save to replay without replacing the result. No downloads, packages, SDK installs or device changes are needed.

Both positive archives contain the same exact manifest and same two DEX byte streams, with the streams in reverse ordinal order. The probe expects manifest-selected ReportScreen to move from unit 1 to 2, while preserving the JVM reference result 59, constructor and inheritance behavior, field resolution, and the same 31 owned guest instructions. For each runtime dispatch it looks up the independently decoded instruction's original local method ID and compares its declared reference. Then it checks virtual inheritance against the actual defining DEX, including the cross-unit static call. Independent raw field references include both int and owned object fields at five cross-unit field sites. Runtime class-origin receipts must match actual DEX class definitions.

The positive layouts also succeed with exactly 31 fuel; one step short publishes no stdout. The validly signed intentionally duplicate archive, both unsigned layouts, and a temporary one-byte mutation are rejected without a partial result. Reports contain version/hash pins and actual process transcripts. Child processes are run and reaped synchronously.

This proves modeled cold Activity method execution across two DEX units on Windows using only the owned test packages. JVM stubs are not Android. Real Android reference is NOT RUN, with no adb/install/settings/device actions; no framework rendering, general ART/app compatibility, vendor apps, Chrome or Roblox tested.
