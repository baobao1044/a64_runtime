# Phase 7R - Standard SDK TextView in the shared portable DEX runtime

**Verified on Windows:** 695 release tests, 42 groups, zero ignored, clean rustfmt and fresh all-target Clippy with warnings denied. Two independent CLI/GPU repeats on the final frozen release. The snapshot and probe both have SHA-256 **682bcea79be9e56e77e295741271487359ee1d1593f63520a97454370487f23c**.

The signed-package worker authenticates APK v2, checks the caller-authorized complete archive hash, then chooses the actual single manifest launcher and ordered canonical DEX. The same bounded VM lifecycle runs the guest constructor and onCreate. It decodes DEX modified UTF-8 string IDs (including checked multi-DEX relocation without changing PCs) and models only the exact typed public SDK calls in scope. A TextView belongs to its actual initialized Activity context. The worker emits a host SVG only if guest code attaches that TextView, sets its valid text, and returns successfully. Manifest labels do not feed the renderer.

| Exact owned, unchanged APK | Actual guest source and result | Launcher / budget |
| --- | --- | --- |
| Literal | D8 const-string and setText: `Chào thế giới ☀ <tag>& "7R"`; special characters are escaped in SVG text, not markup | DEX 1 of 1; 9 |
| Resource A | inherited getString(0x7f010001) and setText: `Café 58 ☀ <a>& A` | DEX 1 of 1; 11 |
| Resource B | `Chào 73 ☂ <b>& B` | DEX 1 of 1; 11 |
| Multidex Resource A/B | Unchanged Activity DEX bytes are moved behind a real inert classes.dex; each result is byte-for-byte its original SVG | each DEX 2 of 2; 11 |

The single-DEX A/B/wrong-resource packages have byte-identical DEX and binary manifest, and a deliberately different app-label slot at 0x7f010000. Only their default resource table changes. Google apksig verified the test signatures; this does not confer publisher trust. The independent probe parsed D8 instructions and compared genuine AAPT2 dump evidence. Exact guest fuel reproduced each success; one step less never emitted a byte of SVG, including both secondary DEX layouts. Across 15 process controls, no failure emitted a frame (including unsigned, changed bytes, wrong/malformed hash, missing resource, a view that was never attached, and invalid budget).

The separately authored QA harness read output XML and sent its guest text rows through a pinned Windows font/raster/GLES pbuffer path. Three 512 x 512 RGBA8 snapshots matched all **786,432 pixels** (3,145,728 bytes) on ANGLE Intel UHD 620/D3D11. Nine independent alternate/blank label controls did not match. This is Windows host text rendering from verified SVG content, **not** rasterization of Android TextView by Android or a claim about Android layout. There was no visible desktop UI interaction in this gate.

## Replay and boundary

- Process replay: py -3 -B fixtures/portable_android_view_process/probe.py --save on the matching release. The preserved release is target/qa_snapshots/7R/a64_runtime.exe; the current probe uses target/release/a64_runtime.exe, so check its hash against the frozen result before comparing exact evidence.
- CLI: a64_runtime apk-portable-text-verified FILE.apk SHA256 [fuel]. Stdout only contains a complete validated UTF-8 SVG on success; stderr contains a typed diagnostic or exact execution/DEX-origin receipt. Test profile cap is 2 MiB/4,096 instructions; only already-authorized owned packages are in scope.
- Evidence: fixtures/portable_android_view/{provenance.json,multidex-provenance.json}, fixtures/portable_android_view_process/{qa-windows.txt,windows-proof.json,preview-*.svg,readback-*.png}.
- Android reference: **NOT RUN**. No previously authorized booted Android environment was surfaced (docs/ANDROID-REFERENCE-7Q.md). No adb/device startup, install, official APK acquisition or protection workaround. Official Chrome Android and Roblox: **NOT RUN**.
- Next: docs/PORTABLE-ANDROID-INPUT-NEXT.md, real registered Button callback in the same reusable VM with persistent guest state (not the fixed legacy demo), then broader ordinary signed-app qualification. This phase alone does not demonstrate vendor readiness.
