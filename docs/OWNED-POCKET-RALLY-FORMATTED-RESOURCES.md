# Pocket Rally: bounded portable formatted resources

Wave 33 uses the original 11,880-byte, signed Pocket Rally APK from Actions
run `50954473371`, artifact `17502978579` (SHA-256
`f1e6dd65956df19ff5ed930ff3a861e5b3be23d25dbe2b09de7450e353d1e836`).
The app and build are unchanged.

The compiled `ScoreActivity.render()V` in `classes2.dex` uses
`Integer.valueOf(I)Ljava/lang/Integer;` at PC 6, `new-array` with
`[Ljava/lang/Object;` at PC 11, `aput-object` at PC 14, and
`ScoreActivity.getString(I[Ljava/lang/Object;)Ljava/lang/String;` at PC 16.
It then passes the resulting string to `TextView.setText(CharSequence)`.
Default resource `0x7f030002` contains exactly `Score: %1$d`.

The portable runtime admits only that Object[] type, and only the modeled
allocation/boxed-integer-or-null store and exact inherited getString prototype.
Arrays have independent, zero-initialized reference cells. The formatter uses
an authenticated table's existing default text-selection and references,
with at most 16 integer slots and 1024 UTF-16 code units of input and output.
It implements `%d`, one-based `%N$d`, and `%%`, with separate ordinary and indexed
cursors and locale-invariant ASCII decimal digits/minus. It does not model Android
locale selection, unboxing, arbitrary Object[] APIs, width/flags, or formatting
other Java types. Errors roll back the callback rather than partially committing a
frame. The separately supplied owned resource table is hash-verified by the CI
driver before the controlled test. That test does not execute the original app.

The branch-only Windows workflow compares the signed worker against unchanged
Wave 32 `fa1f7ad32b1831f928b8f817cdefbb55087dbb88` with the exact same APK.
It requires advancement past the unsupported DEX type to the independent
parameter-type gate, not a displayed Pocket Rally frame. The next independent
prototype from the same DEX is `Bundle.getInt(String):int`; state restoration,
XML layout inflation, and Pocket Rally UI behavior are not covered. The original
Settings APK independently controls for input and Back on the candidate worker.
No visible Windows desktop, physical Android device, or general APK support is claimed.
