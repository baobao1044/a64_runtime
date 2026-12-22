# Pocket Rally: captured-object static-to-private render

The unchanged signed 11,880-byte Pocket Rally APK is
[artifact 17502978579](https://github.com/baobao1044/a64_runtime/actions/runs/50954473371/artifacts/17502978579),
SHA-256 `f1e6dd65956df19ff5ed930ff3a861e5b3be23d25dbe2b09de7450e353d1e836`.

The original listener uses the captured Activity object at DEX PC 9 in
`invoke-static {v0}` to package-private synthetic static
`ScoreActivity.access$100(ScoreActivity):void`. That accessor's PC 0
is `invoke-direct {v0}` to genuinely private `ScoreActivity.render():void`
(method #19, flags `0x2`). It renders on the actual passed object.

The portable runtime now links exact owned `(T)void` static methods with
the typed parameter descriptor, in addition to the existing `(T,int)int`
shape. Calls require an actual ready assignable owned object and preserve
ordinary package/member visibility. Synthetic flags do not grant access.
Private direct instance calls are deliberately only ordinary private
`()void` definitions, on the exact declaring class, with a ready assignable
receiver. A subtype instance is legal for the declaring caller; a sibling
or subtype caller cannot access the private helper. No inherited or virtual
selection is used for private direct calls. Constructors and unimplemented
reference types retain their existing rules.

The independently linked controlled listener calls both real guest helpers,
dispatches the private rendering body on its own captured Activity, and
tests separate instances, wrong modes/access/types, and fuel rollback.
With the original hash-pinned resource table a separate test emits
`Score: 5` and then `Score: 10` through that same controlled path.
The original APK still emits no frame: the next tested Windows DEX stop is
the distinct constructor `ScoreActivity$1.<init>(ScoreActivity,int):void`
(prototype #14). Neither original app launch nor an Android or visible
desktop test is claimed. Original signed Settings input/Back and the
separate owned XML layout test remain controls.
