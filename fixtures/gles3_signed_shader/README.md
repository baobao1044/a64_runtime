# Verified signed-split GLSL byte provenance

This proof takes the exact shader bytes from the Rust CLI's signed-asset read.
It does not load shader files or find a host shader with a matching color.
The locally built Rust executable verifies the owned base + feature split.
Both pinned archive provenance and stage-specific source SHA-256 must match
before the fixture starts ANGLE. The returned source_hex bytes are passed
unchanged, with an explicit length, to glShaderSource.

~~~powershell
cargo build --release --locked --offline
python -B fixtures/gles3_signed_shader/probe.py
~~~

The only positive inputs are ../signed_shader_splits/base.apk and feature-A.apk
or feature-B.apk. Both variants have the same 253-byte stored vertex asset;
only the 132-byte DEFLATE-compressed fragment in the feature differs. The
fixture asks the trusted absolute local Rust executable to resolve
vertex.glsl and fragment.glsl. No shell, user-provided files, shader paths,
DLL paths or shader text are accepted. A disagreement between the fetched
bytes and the fixed allowlist is rejected even if the archive was correctly
signed. A wrong signer, unsigned part, unknown leaf and absent asset all
fail Rust extraction with no source output before any GPU setup.

Using the previously pinned x64 ANGLE installation (verified absolute paths
and DLL hashes), Intel UHD 620 hardware D3D11 compiles both variants in one
32×32 EGL 1.5 / GLES 3.0 pbuffer. A magenta clear sentinel establishes that
successful readback observes the current surface, before exact GPU draw
verification. All 1,024 RGBA8 pixels in each frame match independent expected
bytes and SHA-256:

| Feature | Actual uniform RGBA8 | Actual SHA-256 |
| --- | --- | --- |
| A | 255, 0, 0, 255 | 4ab589b8423c13f8f33994356d5b696d9b3b56d968e1939f2088c53b5149e6cf |
| B | 0, 255, 255, 255 | f8189aede8290aa3c48aa45e4b7946b77aec52fe17e53e67a7166894c7ed9fde |

Two complete repeat runs on Windows produced identical reports; see
windows-proof.json. This is verified APK data feeding a host GLES compiler.
It does not execute guest DEX, implement guest Android EGL/GLES APIs, open a
visible window, establish publisher trust or demonstrate app compatibility.
