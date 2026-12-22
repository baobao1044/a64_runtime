# Private typed nested host codec v1

This is an explicit **in-memory** component layered on
`VerifiedNestedActivity` and its already-authorized, exact signed APK. Wrap
the resulting session in `NestedHostV1`, call `frame_bytes()` and
`decode_frame_v1`, then select an eligible leaf with `HostFrameV1::click_packet`.
Give that packet to its same `NestedHostV1` instance. A successful event
publishes a new generation. No worker command, Tk mode, clickable SVG,
socket, Android device, or original Daymark launch is provided.

Integers are unsigned big-endian; no padding or trailing bytes are allowed.

- Frame `NFV1`: owner (u64), generation (u64), leaf count (u16); each leaf
  has kind (u8, 1 label / 2 button), action slot (u16, zero means absent),
  x/y/width/height (four u16), caption byte count (u16), then exact UTF-8.
  Leaves are in model order and retain real host bounds. There are at most
  17 bounded, disjoint rectangles in the 360×640 viewport. Coordinates are
  estimated host layout, not Android styling or glyph measurement.
- Event `NEV1`: owner (u64), current generation (u64), button slot (u16),
  fuel (u16, 1–4096). The current endpoint owns the route table. A slot
  or owner number is a local identifier, **not** authentication or a
  cross-process capability. VM handles never appear in frame or event bytes.

Guest callback writes, next frame and replacement routes are staged before
commit. Invalid, stale, cross-endpoint, over-budget and unrouteable requests
do not publish new state. The prior flat worker/Tk and the inert preview
stay unchanged. The controlled Windows witness uses actual linked owned
guest listeners plus the frozen Daymark resource data; the stock Daymark
Activity still stops at its independent DEX class-flags gate.
