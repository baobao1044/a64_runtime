# Headless Activity lifecycle — verified on Windows
- cargo run --offline --locked --release -- apk-lifecycle fixtures/launcher/launcher.apk
- Runtime resolves com.example.launch.MainActivity and executes its guest constructor and onCreate(Bundle) methods from DEX, with validated direct and virtual superclass references.
- Each method's exact two-instruction budget works; a short budget, no launcher and a truncated package fail.
- Release gate: 91 passed, 0 failed; strict Clippy passed on Windows.
- The superclass methods are local no-op stubs. No APK signing, OS installation, full Android framework, or visual launch was demonstrated in this milestone.

