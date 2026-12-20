# Phase 7R: signed TextView input to a host SVG

From the offline configured Windows x64 project root:

    py -3 -B fixtures/portable_android_view_process/probe.py --static-only
    py -3 -B fixtures/portable_android_view_process/probe.py --save

The first command checks immutable artifacts and cached AAPT2 metadata without executing the runtime. The second verifies the actual release CLI, then saves windows-proof.json, three SVGs and three real GPU readbacks only after all checks pass. Omit --save to replay, or use --no-pixels for strictly an SVG/process proof. No SDK installation, new packages, network, Android device, or visible window is required.

Literal text is derived from the actual signed DEX const-string. The two resource variants use byte-identical DEX and binary manifest but different compiled ARSC. AAPT2 identifies the app-title decoy at 0x7f010000 and the guest-selected 0x7f010001; the probe independently decodes that instruction and each genuine call target. Unicode, punctuation and XML metacharacters must survive strict UTF-8 SVG parsing as text nodes only. Two further signed variants have the same Activity DEX in classes2.dex while an inert ArchiveMarker owns classes.dex; their output SVGs must match the corresponding single-DEX layouts byte-for-byte. The receipt moves from launcher unit 1 to unit 2.

The complete straight-line fixture paths require 9/11 guest instructions. The minimum budget reproduces the output, while one less fails without stdout. Also rejected without an SVG: unsigned input, a one-byte owned DEX mutation, incorrect/malformed byte pins, a requested resource absent from the table, a TextView whose guest never attaches it, and out-of-range fuel.

The saved optional PNGs are actual 512×512 offscreen GLES RGBA8 readbacks. The raster input is only the labels decoded from the actual runtime's SVG. Their complete masks and pixels are checked against independent pinned-font references; no PNG is fabricated from a reference. The host, not Android, supplies font drawing and GPU composition.

This is bounded Windows guest TextView content extraction and a host preview. Real Android is explicitly NOT RUN: no installation, adb commands, settings, OS TextView layout, launcher UI, general APK compatibility, Chrome or Roblox were verified.
