# Linux Release library platform scope

The exact integrated Wave 23 baseline
(f2d132d315034b1065d145135126adac650500cf) failed 23 full-library tests on
Linux x64. They stop at Windows CNG-dependent APK admission or the
built-in fixture byte pin. A few assertions reported no worker output or
a different reason because they never reached the downstream operation.
No evidence here identified a native JIT, graphics, DEX or worker
implementation defect. This does not add a Linux signing provider, change
authentication, or make Windows-only signed APK coverage portable.

| Calls requiring Windows CNG | Tests scoped on Linux |
|---|---:|
| Authenticated Binder activity, callback, UI, and connection/dispatch | 13 |
| Owned portable DEX or built-in APK lifecycle admission | 7 |
| Authenticated private worker result limit | 1 |
| Authenticated owned loopback HTTP responses and manifest/fuel checks | 2 |
| **Total** | **23** |

Only these tests are visibly ignored on non-Windows hosts, while still being
compiled. The full Windows suite must run and pass all 23 by name.
The already-ignored original APK cases are separate. Explicit loopback grant
denial and unsigned Binder callback refusal now have standalone tests on all
hosts. Five Linux tests use unchanged owned fixtures to prove rejection at
the unavailable signer/fixture-check boundary. Worker checks verify no
output before refusal. Existing parser, interpreter, framing, and fail-closed
controls are not disabled.

The branch workflow runs both full Release suites on each host, compares
test names and status, rejects unexpected skips, and verifies byte-identical
production source above each edited test module. No native JIT or graphics
success is inferred from a scoped test. This is test organization and
explicit negative coverage, not a runtime portability fix.
