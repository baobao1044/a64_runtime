# Preinstalled Windows graphics capability and WARP comparator

This is a test-only, headless host reference. It does not change the
runtime or qualify runtime ANGLE. The bounded preflight reports fixed
known provider/system/browser locations without loading browser-private
DLLs, downloading drivers or installing SDK packages. It requires valid
Microsoft Authenticode signatures and AMD64 headers on the three relevant
System32 modules before any WARP run.

The owned C++ comparator uses [the system WARP device](https://learn.microsoft.com/en-us/windows/win32/direct3darticles/directx-warp)
by explicitly passing `D3D_DRIVER_TYPE_WARP`,
[ClearView](https://learn.microsoft.com/en-us/windows/win32/api/d3d11_1/nf-d3d11_1-id3d11devicecontext1-clearview)
for rectangles, and a [CPU readback staging texture](https://learn.microsoft.com/en-us/windows/win32/api/d3d11/ne-d3d11-d3d11_usage).
It verifies the actual DXGI software flag and loaded System32 WARP module.
No window, swap chain, shaders, Android app, or physical GPU request.

The comparison uses the unchanged [owned ARM64 software fixture](../../docs/OWNED-GUEST-SOFTWARE-EGL.md)
on exact public Wave 64. Both sides read every RGBA channel, with D3D top-down
rows normalized to increasing guest y. Match the asymmetric 5×3 result
`RRRRR|KGGKW|BBBBB`, then a recreated 3×2 texture cleared explicitly on
WARP (`KKK|KKK`) and finally `BWB|BWG`. A match is limited to those
offscreen rectangle/readback results, not equivalence of graphics APIs,
uninitialized texture behavior, renderer backends, or performance.

The current runtime ANGLE probe uses an explicit D3D11 hardware path. A
browser-private ANGLE pair found on a hosted image is not evidence of
standalone supported deployment; consult
[upstream ANGLE development guidance](https://chromium.googlesource.com/angle/angle/+/main/doc/DevSetup.md)
for an independently approved and traceable build. A blocked status is not a
backend pass.
