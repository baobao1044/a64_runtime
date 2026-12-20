# Phase 7D: guest input changes native result in one fixed APK

- Same verified/pinned v2 APK, same content and same provider on both clicks. DEX stages counter 1 then 2; verified actual Smoke.answer(I)I forwards the incoming register to the static private JNI declaration. Native PLT provider executes real ADD W0,W2,#7 and RET. Actual committed UI label sequence: 0, 8, 9.
- 11 outer guest callback instructions + 3 nested DEX forwarding + 12 ordinary ARM instructions = 26 total per matching click; 25 (after native return and staged setText) cannot commit count/label. The next valid click advances once. Wrong controls avoid native and invalid signer/input fails before execution. Prior constant-provider profile remains separate.
- Independent JVM runs only a nonpackaged test double; independent Unicorn checks same provider 1->8/2->9 on two placements. Both complete signed Rust integration controls pass on Windows.
- Focused CLI: a64_runtime apk-click-arg-jni-verified fixtures/signed_click_arg_jni/click-arg-jni.apk.
- Running a real APK-shaped program is still distinct from supporting the official Roblox client. Next independent native proof: initialize a checked real PT_TLS template per guest.
