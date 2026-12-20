# Next shared-runtime gate: persistent Android SDK Button callback

This follows the 7R portable view model. The host SVG and offscreen pixel proof are not Android composition. The older 7N Button demo is a separate pinned profile; avoid routing a new app through its special command.

## Acceptance

- One owned signed, ordinary SDK Activity launches through its authenticated manifest. Real guest code constructs a Button using its Activity as Context, initializes visible text, registers its real View.OnClickListener and attaches the same view. No APK-name, Java class-name, callback-name guessing beyond the exact SDK contract, or host-invented label.
- Bounded decoder and linker support the needed exact SDK model: Button(Context), inherited TextView.setText(CharSequence), setContentView(View), setOnClickListener(View.OnClickListener), and one concrete owned class declaring the exact interface and real onClick(View)V method. Preserve typed args, visibility, method identity and class origin. Don't accept unimplemented general interfaces by treating every owned object as a listener. Other Android methods stay explicitly unsupported.
- Keep the guest heap/view and registered callback alive for at least two host click events. Both enter the actual same callback using the attached view reference and publish view state only when a complete callback succeeds. Test ordered successful events, old/unattached view, no listener or wrong listener, exact shared budget, mid-event fuel failure, and independent fresh sessions.
- Use one QA-owned blind or independently authored second variant that diverges in callback data source or object identity and is pinned before the runtime entry is tested. Have QA inspect actual DEX calls/callbacks and record raw signed hashes and first unsupported diagnostic; outputs cannot be guessed from fixture names.
- Existing Tk remains a host presentation; if feasible wire the release worker to the existing window (no second frontend) and confirm genuine widget invocations against the long-lived worker without disturbing other desktop apps. Host UI/Python is not Android input dispatch.
- Stronger reference is the exact same signed owned APK on an already authorized legitimate Android environment. No connected/authorized reference was surfaced in 7Q; do not start adb, install/boot an emulator or sideload any APK without permission. Report NOT RUN unless actually verified.

## Priority after this

Avoid a long sequence of one-widget fixtures. Use the common lifecycle to run an independently authored larger first-party SDK app and measure where it stops, then fix the first ordinary blocker (exceptions, layout/invalidation or app-owned process/native threads) in the shared runtime. Actual official Chrome/Roblox acceptance is still independent: unchanged authentic packages and an authorized environment must be established; no bypass, device spoofing or modified vendor APK.
