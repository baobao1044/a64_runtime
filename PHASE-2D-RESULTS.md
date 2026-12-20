# First visible APK preview — verified on Windows
- Input: fixtures/textview/textview.apk, locally built and unsigned, no GMS. Linker/runtime reads actual binary AndroidManifest and actual DEX.
- CLI: cargo run --offline --locked --release -- apk-preview fixtures/textview/textview.apk textview-preview.svg
- Rust executes the launcher constructor and a controlled Dalvik subset of onCreate to instantiate TextView, set guest text and attach it via modeled setContentView. The guest controls text; only a restricted host preview renderer draws the SVG.
- Output text: Hello from APK. An independent rebuilt fixture supplied GUEST B: Tea & Bread; the XML parser saw the substituted text exactly, with valid XML escaping. Checked-in APK was not changed by that test.
- Release validation: 107 passed (82 unit, 25 integration), 0 failed, strict Clippy clean.
- This demonstrates one owned guest app's static preview; no full Android window, interaction, APK installation/signing, third-party compatibility, or FPS claims.

