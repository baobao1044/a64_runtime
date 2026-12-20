# Signed GLSL ES 300 split fixtures

`base.apk` is a fixed manifest-only base. `feature-A.apk` and `feature-B.apk` have the same declared `feature_shader` split name. All three have `com.example.shadersplit` package/version 42 and share the same ephemeral v2 certificate. Use the base and exactly one alternative. There is no DEX, GMS, compiled resource table, native code or app launch here.

Each feature stores `assets/vertex.glsl` (the byte-identical GLSL ES 300 fullscreen triangle from `fixtures/gles3`) and deflates `assets/fragment.glsl`. Their manifests and vertex bytes are identical; only the plain-text fragment shader changes. The CPU oracle below assumes RGBA8 on a 32×32 surface, one fullscreen triangle, and no blending. All pixels are uniform and their byte hash is orientation-independent. **These are expected values, not GPU results.**

| Feature | Expected RGBA8 at every pixel | CPU SHA-256 of 4,096 raw RGBA bytes |
| --- | --- | --- |
| A | `(255, 0, 0, 255)` | `4ab589b8423c13f8f33994356d5b696d9b3b56d968e1939f2088c53b5149e6cf` |
| B | `(0, 255, 255, 255)` | `f8189aede8290aa3c48aa45e4b7946b77aec52fe17e53e67a7166894c7ed9fde` |

Exact archive and shader SHA‑256 pins, public signer DER SHA‑256 and expected pixel metadata are recorded in `provenance.json`. Both GLSL assets are plain LF-terminated ASCII text. Later graphics proof should only compile bytes extracted from verified APKs that match the exact approved shader hashes; this fixture does not invoke a graphics driver.

## Recheck or regenerate

Requires Python 3.8+, a local JDK and the existing pinned official apksig 8.3.2 JAR. The same wrapper as `fixtures/signed_splits` checks official APK signatures (v2 `0x0103`, RSA‑2048, APIs 24–27). The script never downloads or installs anything. Fresh signing generates a new ephemeral test key, so signed hashes change while the unsigned members remain the same; private keys and the JAR are not archived.

```powershell
python fixtures/signed_shader_splits/build_fixture.py --jdk 'C:\path\to\jdk' --apksig 'C:\temp\apksig-8.3.2.jar' --verify-only
python fixtures/signed_shader_splits/build_fixture.py --jdk 'C:\path\to\jdk' --apksig 'C:\temp\apksig-8.3.2.jar' --out "$env:TEMP\owned-shader-splits-new"
python fixtures/signed_shader_splits/verify.py
```

`verify.py` uses Androguard 3.3.5 to decode the split manifest independently and compare exact ZIP members, compression methods, GLSL bytes and calculated CPU pixel expectations.
