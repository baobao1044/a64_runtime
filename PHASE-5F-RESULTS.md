# Phase 5F: standard compiler Activity preview

- Windows release: 320/320; strict library Clippy passed.
- Two reproducible, first-party javac+D8 APKs launch MainActivity through apk-preview. Independent Androguard and XML checks matched "Hello from D8" and "D8 control text differs", exactly the different strings supplied by guest code.
- Support remains narrow: accept the inherited setContentView(View) through the direct Activity subclass only when there is no guest override; allow typed p1 reuse only after invoke-super. Legacy strict reference reader and prior TextView/multidex tests continue to pass.
- 7 OnCreate instructions succeed; cutting to 6 fails without returning a frame. An SVG host preview is not a running Android window or completed app installation.
- Next gates: the owned native two-library import pair and host GLES3 pbuffer. Roblox has not run.
