# Offline software-renderer checks

From this checkout on Linux x86-64, with an already installed Rust **1.100.1**
`x86_64-unknown-linux-gnu` compiler, standard library, and host linker:

```sh
sh tools/software-renderer/check.sh "/absolute/path/to/installed/rustc"
```

Pass the actual installed compiler, not a rustup shim. No Cargo registry,
downloads, APKs, Android SDK, graphics drivers, display, or root runtime build
are needed. Paths with spaces work when quoted.

The runner compiles a small wrapper that uses the checkout's actual
`src/guest_gles_bridge.rs` and `src/guest_mem.rs`, with no copied product code.
The renderer's existing relative `#[path]` for tests resolves the real tracked
`fixtures/arm_egl_tex_redefine/texture_test_view.rs`: a 264-byte Rust
test-only accessor, not a binary fixture. Keep all three source paths intact.

The runner verifies all 20 named tests exist before executing any of them.
It uses exact names and rejects filtered or ignored tests, so renames cannot
silently look green. It runs checks for queued resize, draw state after UI
blits, outline compositing, UI clears, scissored blits, and typed readback
with separate READ/DRAW bindings. It also checks stencil rejection, masked fail
and pass operations in legacy textured draws, and preservation of READ/DRAW
bindings and offscreen pixels across UI overlays. Three checks for the single
color output cover per-framebuffer draw-buffer selection during clears and
geometric draws, after software overlays, and across framebuffer deletion,
creation and surface replacement. Another check verifies that software color
blits honor the destination's disabled draw buffer, with and without scissor,
independently of the source's draw-buffer selection. The two-pass integration test
checks a scissored texture blit into a renderbuffer, then an unscissored blit
into the default surface. Typed readback checks the source and intermediate remain
unchanged and the final 4×2 image matches its literal RGBA fixture, with
destination canaries at each read. For example, the existing draw-state test
checks the red pixel at (1, 1) and green pixel at (14, 14) in a 16×16 RGBA
image after a UI blit and a redraw with the same vertex bindings.

The command prints a fresh private work directory under `TMPDIR` (or
`/tmp`) and leaves its test binary and logs there for inspection. All compiler
output, including any warnings, is saved in `compile.log`. If the build
fails, the runner also prints those diagnostics. This is a software-only
regression check, not the full runtime test suite, a GUI test, an
ANGLE/Windows test, or evidence of Android app compatibility.
