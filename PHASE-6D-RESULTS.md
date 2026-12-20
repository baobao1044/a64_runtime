# Phase 6D: real Activity renders its own JNI result

Windows 398/398 release and format/library Clippy passed.
- Authenticated owned Java/D8 APK; onCreate from actual DEX calls Smoke.answer then Integer.toString, puts resulting String into TextView, and attaches it.
- Exact host-run provenance: byte-identical DEX and consumer, only provider ARM64 ELF changes; outputs 42/99 after its genuine PLT call. No injected text or DEX string literal in the native UI profile. Guest typed move-result and move-result-object enforced.
- Shared budget 28 guest instructions including constructor, onCreate, nested scalar DEX and guest ARM steps; 27 cannot publish a frame. Modified signature or no launcher fail. Existing plain UI and JNI tests still pass.
- Evidence: proof-signed-ui-jni-20261218/frame-42.svg and frame-99.svg parsed independently as XML from the actual CLI. This is a host SVG, no installed Android UI or APK GLES app.
- Next: native EGL Windows surface and bounded modeled C data-copy hook on owned fixture. Roblox remains untested.
