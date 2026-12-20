# Callback checkpoint after executing onTransact (owned APK)

Use the unchanged signed com.example.binderactivity fixture and its checked DEX. Do not compile away its ordinary try/finally or add a test-only bypass. Phase 7L proved server-side onTransact; the Windows host currently supplies its test requests. It has not yet demonstrated a guest-originated client transaction.

| Guest method | Existing fixture evidence | Condition to advance |
| --- | --- | --- |
| EchoConnection.onServiceConnected(ComponentName, IBinder)V | method 21, 3 registers, 3 incoming, one try item; const/16 35 → static roundTrip → move-result → instance lastReply field → return | Deliver the already bound modeled endpoint to the actual guest connection object. The app's own instruction must specify 35; don't pass 35 to a host override. Commit the exact owned field only after the guest normal return. |
| EchoConnection.roundTrip(IBinder, int)int | method 23, 5 registers, 2 incoming, two try items; two obtains, interface token and int, invoke-interface transact, validate reply, two recycles, return | Use separate typed request and reply leases. Route the real guest transact call through the existing authority and onTransact VM; consume the real Boolean and signed i32, not a host-supplied result. |
| EchoConnection.onServiceDisconnected(ComponentName)V | method 22; guest loads 0 then writes the same owned field and returns | Deliver ordered disconnect; the old capability remains unusable, connection object reports 0 only after executing the callback, and a fresh bind requires a fresh endpoint. |

### First reusable parser and VM gaps
- Expose actual bounded DEX try table and encoded catch-handler metadata rather than treating nonzero tries as already interpreted. Require instruction boundaries, non-overlapping protected ranges, actual owning method/type, and proper move-exception targets. Enforce exact callback, helper, field and method prototypes through DEX tables; the fixture listing documents observed IDs, not runtime constants.
- Add structural invoke-interface 35c and the permitted typed operations used by this fixture. Keep this profile separate from the scalar/JNI profiles; a decode success is not authority to call arbitrary framework methods. Use the unchanged receiver and lease identity, bounded VM fuel, and an atomic per-call reply; no native host pointers.
- Normal interaction: guest bind → guest callback → guest client Parcel → modeled session dispatch → actual guest onTransact → consumed guest reply → lastReply=42. Cross-check a second argument through the real roundTrip method to distinguish computation from a fixed 42.
- Negative gates: caller cannot use another session's endpoint or a recycled Parcel; wrong interface never yields a successful client reply; known remote-false/failure goes through actual finally cleanup exactly once per lease and correct guest exception handler. No field publication on any aborted callback. Restart and compare independent sessions.
- Real Android kernel Binder/App UIDs, broader framework, renderer isolation and vendor applications remain separate acceptance gates. Neither Chrome Android nor Roblox has been run here.

