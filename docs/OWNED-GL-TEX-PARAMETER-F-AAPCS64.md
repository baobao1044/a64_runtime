# Owned AArch64 glTexParameterf ABI and state

The owned-ELF constructor
`BionicJniBridge::link_with_aapcs64_gl_clear_color_and_tex_parameter_f`
selects standard float arguments for these two modeled operations only.
The mixed function `glTexParameterf(GLenum target, GLenum pname, GLfloat value)`
reads target/pname from W0/W1 and value from S0, the first FP argument register
([AAPCS64 §6.8][abi]). The original constructors and the Wave 28 ClearColor-only
selector still read this function's float bits from W2. No APK path opts in;
`glUniform1f` remains outside the Bionic bridge.

The new mode requires an uploaded texture bound to the modeled 2D target. Valid MIN_LOD and MAX_LOD
values persist independently on each modeled texture and are inspectable via
`GuestGlesContext::texture_lod_bounds`. Their initial values are -1000 and 1000
([OpenGL ES texture state][es]). The scalar and existing pointer-vector LOD
setters update the same state after validation. This does not implement software
mip selection, texture sampling changes, or a guest query API. The existing
image-redefinition path creates a fresh backend texture record; retention across
a same-name `glTexImage2D` redefinition is outside this scope.

With official Clang and LLD (or the pinned Rust toolchain's bundled LLD):

```sh
python -B fixtures/arm_egl_tex_parameter_f/probe.py --triple x86_64-unknown-linux-gnu --out wave29.json
```

On Windows x64 use `x86_64-pc-windows-msvc`. The tool builds the same owned C ELF
for the two old bridge modes and the new mode on each host. The compiled mixed
caller loads S0 without changing the deliberately different W2. It uploads real
1×1 guest textures via GLES, invokes PLT entries, and checks exact retained
state, bad target/pname/nonfinite inputs, zero with NaN in the unused W2,
pointer-vector state, and texture isolation after rebind. It also reruns the
unaltered Wave 28 ClearColor and Wave 27 software-pixel tests.

This tests software state and measures guest CPU execution. It does not test
ANGLE, GPU-rendered output, Android, an APK, a visible surface, or a device.

[abi]: https://github.com/ARM-software/abi-aa/blob/main/aapcs64/aapcs64.rst#parameter-passing-rules
[es]: https://registry.khronos.org/OpenGL/specs/es/3.1/es_spec_3.1.pdf#page=387
