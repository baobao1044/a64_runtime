# Signed guest HTTP compatibility probe

Two owned APK v2 fixtures contain byte-identical pinned javac/D8 DEX; the permission control omits INTERNET. This gate authenticates the archive, pins signer and DEX bytes, resolves the exact Socket/streams methods and bytecode, and requires explicit local grant. It does not grant Android permissions.

Proof is a restricted translation of one complete D8 method, not a general Android interpreter or a browser. It lifts the 40 request bytes and 38 expected header bytes from code data, then checks raw wire data. Successful path has an equivalent 294 guest-op budget.

On Windows, the unchanged signed fixture observed two responses, 42 and 99, over a freshly created private IPv4 loopback TCP pair. The transport observes request bytes and FIN, hands the 39-byte wire response and completed stream to the guest profile, and makes no external connection. Negative gates cover grant, manifest, budget 293, DEX profile, corrupted archive, incomplete/bad header and extra wire data. All 9 targeted tests passed.

This does not run Chrome Android, Chromium, WebView, or Roblox. The standalone HTML/JS server proof is separate.


Phase 7G: 548 Windows release tests passed. Signed D8 fixture completed HTTP over owned loopback for replies 42 and 99. See PHASE-7G-RESULTS.md.
