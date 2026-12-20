# Guest-selected text on a Windows hardware pbuffer

These two 128×128 PNGs are actual GLES readbacks, not mock-ups or captures of an Android screen. No user-visible window is opened. The PNGs preserve the full pbuffer; the small text row is intentional.

| Signed input | Required guest text | Nonzero coverage pixels | Pixels checked |
|---|---|---:|---:|
| resource-ui-A-v2.apk | Café 42 ☀ | 614 | 16,384 |
| resource-ui-B-v2.apk | Chào 99 ☂ | 595 | 16,384 |

Run from the project root on the configured Windows x64 machine:

```powershell
python -B fixtures/resource_text_gles/probe.py
```

Pass `--save` to refresh the two readbacks and `windows-proof.json` after **both** frames pass. Requires the release Rust executable with `apk-preview-verified`, the owned APKs in `fixtures/resource_ui`, installed Pillow/FreeType, and the pinned Segoe UI Symbol font and ANGLE libraries. The tested versions, hashes, and actual renderer string are in the JSON. No downloads or dependency installation. If dependencies or oracle bytes differ, the test fails rather than changing renderer, fonts or expected output.

1. The probe calls the signed-preview CLI for each fixed, hash-pinned APK, writing a fresh temporary SVG. Only the guest row from that SVG becomes render input. The package title is checked for structure but not rasterized. The unsigned control must fail signature verification and leave no SVG.
2. Pillow/FreeType rasterizes that decoded Unicode row using installed Segoe UI Symbol, 22 px, basic layout, at (6,12). Independent reference literals and **precomputed** L8 mask hashes are fixed in the probe. Inputs with no glyphs, the other variant, a dropped accent, or a missing symbol must fail the mask check.
3. The actual runtime-selected row becomes an R8 texture, with row order converted explicitly for GL. Fixed host shaders copy exact texel coverage into RGB over black (alpha 255). A magenta clear sentinel verifies the pbuffer before each draw. After conversion back to top-down order, all 65,536 RGBA bytes per frame must match the reference; the readback red-channel hash must also match the pinned L8 digest. The PNG bytes are encoded only from those readbacks.

The pbuffer setup and DLL verifier are reused from existing owned ANGLE probes. The new shader and texture upload run on the host. This tests the guest resource-to-host-pixels link only. It does not test Android fonts, shaping, TextView layout, guest GL calls, Android surfaces/composition, general APK support, or production app compatibility.
