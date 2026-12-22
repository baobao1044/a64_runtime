# Owned software RGBA8 texture redefinition

For an already-uploaded mutable software `GL_TEXTURE_2D` RGBA8 object, a
supported level-zero `glTexImage2D` call replaces the image in place. The
guest name, backend identity, compatible sampler parameters, and existing
texture and framebuffer references stay unchanged. Invalid redefinitions
do not change the previous image or parameters. This path accepts client
RGBA/unsigned-byte data, positive bounded dimensions, and either RGBA or
RGBA8 internal format. It honors the modeled unpack alignment.

Only level zero is respecified. Existing higher levels are separate images
and keep their contents until the application explicitly generates replacements
([OpenGL ES 3.0 §§3.8.3, 3.8.10.5, 3.8.14][spec]). The model's other upload paths,
native backends, and sampler defaults are not changed. This does not implement
mip sampling, new levels through TexImage2D, or PBO and allocation-only
redefinition. It supersedes the same-name software RGBA8 limitation documented
in Wave 29.

With official Clang and LLD (or bundled LLD in the pinned Rust toolchain):

```sh
python -B fixtures/arm_egl_tex_redefine/probe.py --triple x86_64-unknown-linux-gnu --out wave30.json
```

On Windows x64 replace the triple with `x86_64-pc-windows-msvc`. The tool
compiles the owned guest ELF once per host and reuses its exact bytes in both
cases. It tests Wave 29 with only read-only, test-only hooks, then the current
tree. In the baseline the bound FBO still shows the old image and the newly
mapped texture has default LOD and filter/wrap. The fixed FBO reads the new
image without reattachment, including an upload with padded source rows.
The fixture checks exact LOD/filter/wrap, identity, previous and regenerated
mip texels, invalid size and border, deletion/defaults, and a second isolated
texture. It also reruns the unchanged Wave 27–29 proofs.

The proof is software-only: Windows JIT and Linux interpreter counts refer to
guest CPU instructions. No Android, APK, ANGLE, vendor, display, or GPU claim.

[spec]: https://registry.khronos.org/OpenGL/specs/es/3.0/es_spec_3.0.withchanges.pdf
