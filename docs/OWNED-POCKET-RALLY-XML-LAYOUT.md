# Pocket Rally: resource-backed layout and typed lookup

The original 11,880-byte Pocket Rally APK remains unchanged:
[artifact 17502978579](https://github.com/baobao1044/a64_runtime/actions/runs/50954473371/artifacts/17502978579),
SHA-256 `f1e6dd65956df19ff5ed930ff3a861e5b3be23d25dbe2b09de7450e353d1e836`.
Its DEX emits inherited `setContentView(int)`, `findViewById(int):View`, then
a checked `TextView` cast in that order. The method owner and call opcodes
are witnessed from the exact immutable DEX.

The portable signed input worker provides only the same authenticated,
byte-pinned APK and verified table to the Activity. A numeric layout ID
resolves through the existing default ARSC path; the exact bounded `res/`
member is read through the APK entry reader, and real binary XML is
inflated. There is no guest path or filesystem interface. The staged subtree
supports one vertical match-parent LinearLayout and up to 16 direct
wrap-content TextViews and Buttons. Optional IDs must be unique and declared
in that table; specified labels must resolve. Supported display-only
attributes do not imply Android styling, layout geometry, or device pixels.
Unknown behavior fails closed before attachment.

Exact inherited virtual `findViewById(int):View` returns the same existing
handle only from the current initialized Activity's attached subtree, or
null on a miss. Portable-only `check-cast` checks modeled View class
assignability against the real current scene, not names or host reflection.
Unrecognized declarations, owners, cast types, or layout shapes remain
unsupported. A missing required APK/table, rejected layout, or callback
failure does not publish a fabricated frame.

The signed Pocket Rally pair stops at the next independent DEX prototype,
the compiler's `ScoreActivity.access$100(ScoreActivity):void` render
accessor, before Activity startup. Separately, a controlled guest uses
the original signed APK's layout and string IDs and verifies ordered
Pocket Rally, tally, Pair, and Bonus rows, repeated identity, scoped misses,
and invalid cast/no-attachment behavior. The tally begins unset in the
XML and the test guest writes the literal 0; the original app has not
rendered or handled clicks. No visible GUI or Android device is claimed.
The original signed Settings input, Back, stale-handle and cold-reset
proof remains a separate Windows control.
