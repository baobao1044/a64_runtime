# Pocket Rally: owned object-plus-int static call

The original signed Pocket Rally bytes are immutable: [artifact
17502978579](https://github.com/baobao1044/a64_runtime/actions/runs/50954473371/artifacts/17502978579),
11,880 bytes, SHA-256
`f1e6dd65956df19ff5ed930ff3a861e5b3be23d25dbe2b09de7450e353d1e836`.

In `classes2.dex`, the package-private static synthetic helper
`ScoreActivity.access$012(ScoreActivity,int):int` (flags `0x1008`) reads the
instance's `points`, adds the integer with DEX signed-32-bit wrapping, stores
the result on that same instance, and returns it. The separate compiler-owned
listener captures the real Activity and the award. It invokes this helper at
DEX PC 4 and ignores the return; at PC 9 it invokes the different
`access$100(ScoreActivity):void` render helper. The latter is out of scope.

The parser preserves the exact owned parameter class through full symbolic
method identity and inter-DEX relocation. The modeled call is an ordinary
static invocation of an exact declared owned target. Normal member access
rules apply to the real caller's class: synthetic metadata does not grant
private or cross-package access. The first argument must be a ready,
assignable owned object, the second an int. The runtime executes the
selected method's actual bounded guest instructions; no name-based
synthetic dispatch, stale object recovery, host object, or extra invoke mode
is admitted. A failed callback does not publish field or frame changes.

The exact pinned APK progresses through the owned accessor prototype
to the next ordinary unsupported `ScoreActivity.findViewById(int):View`
prototype. The Windows signed-worker comparison must observe no frame on
either image. An independent in-memory controlled owned listener fixture
executes the same read/add/write/return sequence (with its own relocated
field ID), verifies independent captured Activity instances and rollback,
and exercises same-name overload identity and ordinary access rejection.
The original Settings APK is the two-screen and Back control. The wave
does not model Pocket Rally boot, resource layout inflation, saved-state
recreation, or a visible desktop/device UI.
