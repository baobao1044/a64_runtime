# Windows runtime preflight: Chrome and Roblox Android

## Local inventory and what runs today

The project-tree inventory found 57 APKs and no APKS, XAPK, AAB or APKM
containers. The release CLI's read-only `apk-manifest` command inspected all
57: every package is `com.example.*` (18 distinct fixture packages). No
official Chrome or Roblox bundle was found in this checkout. No other disk
location, network source, or account was checked. **Official Chrome Android:
NOT RUN. Official Roblox Android: NOT RUN.**

- [`scripts/check-runtime-targets.ps1`](../scripts/check-runtime-targets.ps1)
  runs the actual release CLI on the two owned unsigned AAPT2 APKs. The same
  manifest ID resolves to distinct Unicode strings; this is static inspection,
  not a launcher ([fixture provenance](../fixtures/arsc_label/README.md),
  [integration tests](../tests/apk_label_resource.rs)).
- The signed JNI Activity executes a bounded constructor/onCreate/DEX/JNI path
  and produces a host SVG, not Android pixels
  ([source](../src/signed_ui_jni.rs), [test](../tests/signed_ui_jni.rs)).
  Hidden EGL really draws, reads back and swaps pixels from signed Activity
  state, but its fixed host shader encodes numeric modes, not TextView glyphs
  ([probe](../fixtures/gles3_click_window/README.md)). The Windows frontend is
  a fixture controller, not an Android launcher
  ([scope](../runtime_frontend/README.md)).

## First gaps, before trying either official app

| Target | Known limitation | Not verified without a legitimate package/reference |
| --- | --- | --- |
| Both | No installed Android package/userspace or general Activity framework path connects authenticated resources, guest UI, lifecycle and native surface. The 16 MiB static label probe cannot select resource configurations or merge base/split tables; verified split asset/DEX examples are narrower ([parser](../src/arsc_label.rs), [split test](../tests/signed_code.rs)). | Actual release split graph, ABIs, certificate and first failure. An inspector size rejection would be a tool limit, not an app verdict. |
| Chrome | No normally sandboxed Android renderer child with IPC, storage and rendered local navigation has been demonstrated. The signed guest HTTP path and loopback page are separate transport/oracle proofs ([HTTP result](../PHASE-7G-RESULTS.md), [page oracle](../fixtures/chrome_local/README.md)). | Chromium Content Shell, WebView and Chrome each need their own result. Required Android services/providers or startup errors are not known. |
| Roblox | Owned ELF/JNI fixtures exercise specific imports, not general Bionic, and EGL proofs are not guest GLES/window APIs ([JNI test](../tests/signed_jni_plt.rs), [pixel probe](../fixtures/gles3_signed_shader/README.md)). | Actual native imports, first frame, input and permitted entry into an experience are all untested. Any official integrity or unsupported-environment refusal is a stop, not something to work around. |

## Next decisive test: one signed Activity, real resource text pixels

1. Build two owned AAPT2 + D8 APKs, signed by the same fixture signer. Keep
   manifest and DEX identical: `onCreate` gets a stable `R.string.title` via
   `getString(int)`, then calls `TextView.setText` and attaches the view.
   Change only the title value in the payload resource table, keep a decoy
   string unchanged, and preserve the Unicode controls from the existing A/B
   fixtures. Confirm the IDs and strings independently via AAPT2 dumps.
2. In one runtime path, verify the fixture signature and launcher before guest
   code, then resolve the actual DEX-requested ID from the verified APK bytes.
   Feed only the attached TextView's final guest string into a new EGL text
   draw using a pinned font atlas. Read back and swap the actual window-surface
   frame for each variant; assert expected glyph positions/masks against an
   independent oracle, not merely different pixel hashes. No text input to the
   host, host label lookup, SVG-as-pixels or hardcoded A/B shader modes.
3. Require wrong signer, tampered APK, authenticated absent ID and exhausted
   fuel to reject without a new frame. Record archive/signer digests, DEX and
   manifest equality, actual resource ID, output text, pixel digest, and first
   failure. If a supported Android reference is available, confirm both signed
   variants show the same strings there. This would prove one bounded
   resource-to-glyph path using a host EGL backend, not stock Android UI,
   Chrome or Roblox compatibility.

Afterward follow [the separate target gates](../TARGET-ROBLOX.md). Chrome's
first engine test is a pinned authorized Content Shell on the isolated fixture
with normal sandbox settings. Roblox's first official gate is unchanged
package inventory, only when legitimately supplied; launch and allowed
game entry are separate and require a supported or explicitly allowed setup.
