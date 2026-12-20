# Next portable runtime gate after 7O

7O removes a useful general-runtime limitation: actual typed multi-class construction/override dispatch no longer depends on one particular app shape. It does not remove the next limitation: real Android apps have stateful objects, framework methods and classes across DEX units. Keep each gate measurable and do not widen a trusted CLI to arbitrary APKs just to call it compatible.

## Recommended single next gate: typed instance fields

1. Parse bounded instance field declarations and references from real DEX counters/tables, preserving each class that actually declares the field and its encoded type. Add separate slots for inherited declarations (including legal field shadowing) in the object layout. Check declaration identity, proven ancestor, reference type and relevant accessibility. Continue to reject static state and class initialization until tested and supported.
2. Execute eligible real `iget/iput` forms for i32 and owned reference slots in the portable VM. Represent null explicitly; prohibit reading an uninitialized object across modeled constructor state breaks. Store guest references, not host addresses. Reject wrong owner/type/opcode, cap heap/field size, keep object identity isolated and use one fuel budget through constructor and dispatch. Preserve existing 7O scope for unsupported behaviors.
3. Build two independently named, ordinary first-party class shapes: one uses inherited i32 state with two live objects (one mutation must not change the other); the second stores a permitted owned base-class reference and dispatches after reading the actual field. Cross-check real Java output and DEX field/dispatch destinations, aliasing, wrong-type/receiver controls, and exact fuel. Aim at a reusable field model, not another package-specific VM.
4. After field/linking acceptance, route an independently built owned Android Activity through the reusable core and a narrow modeled ordinary framework bridge. Use the real manifest entry rather than a known launcher name and track what works vs an explicit unsupported boundary. Keep the 7N cooked viewing/graphics setup as a reference, not proof of a new application.

## External boundary

Execution of an actual external SKU needs an explicitly authorized and legitimate unchanged package/split source and an allowed test environment. First do read-only metadata/ABI inventory. Successful sample results do not authorize vendor login, any unrequested account or download action, or work around refusal. Chrome and Roblox remain NOT RUN. See OFFICIAL-APP-READINESS.md for framework, renderer, native library and process blockers.

