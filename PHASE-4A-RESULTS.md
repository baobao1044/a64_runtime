# JNI smoke milestones — Windows

- cargo run --offline --locked --release -- jni-smoke fixtures/jni_apk/jni-smoke.apk
- The fixture DEX argument (37) was passed in W2 to the bundled ARM64 native leaf, with one ARM instruction lowered to native Win64. W0 returned 42. Twelve independent Unicorn leaf executions matched; Apk/DEX/ELF fixture byte inputs were validated. Release milestone: 193 passed, strict Clippy pass.
- cargo run --offline --locked --release -- jni-env-smoke fixtures/jni_env/libjnienv.so
- One aligned, allowlisted JNI GetVersion callback through modeled guest memory executed and returned JNI 1.6 (0x00010006). Guest Stack pointer and caller address restored after a deliberate caller-saved register clobber; 7 instructions fails and 8 succeeds. Eight independent Unicorn checks over two layouts/return values and two budgets. Combined release gate: 200 passed, strict Clippy pass.
- Not demonstrated: general JNI/Android guest service tables, Android install/UI, networked authentication, performance against other emulators, or Roblox compatibility.
