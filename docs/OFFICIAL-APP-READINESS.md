# Official app readiness after the signed integrated UI probe

**Chrome Android: NOT RUN. Roblox Android: NOT RUN.** This document is a local engineering readiness assessment, not a claim about whether either vendor authorizes an unknown runtime or a way around a refusal.

What we verified locally: one unchanged **first-party signed** APK executes real DEX for Activity/Button setup, private callback, a typed modeled client/server Binder call, input and guest view-state update. Guest text from a single long-lived process reaches Windows controls and an offscreen host GLES readback. This is stronger than separate fixtures, but neither general Android UI nor evidence an unrelated APK boots. The 7N worker deliberately pins one owned artifact and fails closed on an unrecognized or unsigned artifact.

| Acceptance blocker | Current distinction | Useful next verified result |
| --- | --- | --- |
| Distribution and environment | Read-only 7N inventory of this checkout found 67 APK files in 21 com.example.* packages, all parsed, no other APK packages or split containers. Neither official package was present; no account or supported/authorized game setup was established. Other folders were not searched. | Explicit trusted package identity, versions, official acquisition provenance, allowed test environment; read-only signed package/ABI inventory first. |
| DEX, resources, lifecycle and framework | Fixed owned profiles, specific class/object methods, single Button and a limited scheduler; not a general ART or Android service stack. | Second independent origin fixture with common calls, branches, exceptions, assets/resources, multiple views/activity transitions and same semantics without package/name-specific additions to core. |
| ARM64 native compatibility | Owned ELF/JNI tests and partial translation; insufficient evidence of full target native link/loader behavior, Bionic coverage, native threads or memory-management assumptions. | A larger legitimate SDK/NDK app exercising native libraries, threads and dependencies end-to-end; record the first unsupported linked symbol/instruction, fail closed and fix ordinary compatibility. |
| Graphics, input, process and networking | Host Tk/GLES proof and isolated Windows pipe sessions; no real Android composition/permissions; network demonstrated on owned private fixtures only. | Real guest-controlled rendering/input lifecycle, renderer isolation and framework availability under ordinary security settings; then an owned private web fixture. |
| Official app execution | Neither official app's first frame, normal input or activity/experience was observed. | Use unchanged legitimately obtained binary and dependencies; allow normal checks. Treat any provider refusal or permission/app-integrity failure as a stop to report, not a reason to disguise host or disable protections. |

The next engineering step should generalize loader and framework behavior rather than present another same-shape signed Button fixture as vendor readiness. Keep ordinary Chrome Android first frame/owned page and Roblox first frame/authorized experience as separate last-mile acceptance gates.

