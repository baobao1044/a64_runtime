# Pocket Rally: scoped Bundle integer operations

The APK is the unchanged signed 11,880-byte Pocket Rally from
[artifact 17502978579](https://github.com/baobao1044/a64_runtime/actions/runs/50954473371/artifacts/17502978579),
SHA-256 `f1e6dd65956df19ff5ed930ff3a861e5b3be23d25dbe2b09de7450e353d1e836`.

The app's `onCreate(Bundle)` invokes Activity super at DEX PC 0, keeps a null
cold path with zero points, and at PC 24 invokes
`android.os.Bundle.getInt(String):int` only on the non-null path. Its protected
`onSaveInstanceState(Bundle)` calls Activity super at PC 0 and invokes
`android.os.Bundle.putInt(String,int):void` at PC 7. Both use `points`.

The runtime models a guest-created Bundle with its exact no-argument
constructor and these two integer methods only. Each initialized object has a
separate, bounded map; keys are non-null case-sensitive guest strings (up to
128 UTF-8 bytes), with up to 16 entries and the existing shared object budget.
Existing keys can be overwritten at capacity. Absent and non-integer entries
read as zero; present integer zero remains a real stored value.
Other Bundle types, overloads, parceling, and field or host-state escape are
unmodeled. The wrong-type default is covered by a typed injected test entry,
not an exposed non-integer setter.

Cold launch still passes actual null to the real modeled superclass callback.
Guest Bundles are event scratch objects and failed callbacks do not publish
writes. This wave does not invoke `onSaveInstanceState`, synthesize a saved
Bundle, persist state, or change retained Activity Back semantics.

The branch-only Windows proof compares Wave 33 against the candidate with the
same pinned signed APK. In the candidate, the first rejected prototype is the
next independent compiler-generated `ScoreActivity.access$012(ScoreActivity,
int):int`; it is diagnosed and remains unsupported. The exact original
`classes2.dex` witnesses that both Bundle prototype shapes are recognized and
this next one still rejects. Controlled guest execution tests exercise the
actual modeled Bundle methods separately, and the original Settings APK
controls for prior input and Back behavior. No Pocket Rally boot, GUI, or
Android device is claimed.
