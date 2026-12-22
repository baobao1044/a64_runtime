# Paired response test: exact Windows demo downloads

The test re-downloads [Wave 24's Wave 23 demo](https://github.com/baobao1044/a64_runtime/actions/runs/50943390691/artifacts/17497849385)
and [Wave 39's Wave 37 demo](https://github.com/baobao1044/a64_runtime/actions/runs/50969458599/artifacts/17509432944),
plus the separate [original signed Settings APK](https://github.com/baobao1044/a64_runtime/actions/runs/50858470631/artifacts/17462832469).
It checks the raw ZIP pin, the ten approved archive members, embedded
provenance, member checksums, matching six Python files and the separately
pinned APK before executing anything. It never rebuilds, re-signs,
changes any input, or re-uploads either demo. Extraction and launch
are exercised with spaces in paths and from an unrelated directory.

On one Windows x64 Actions host with explicit CPython 3.15.3 x64,
the included Tk smoke proves both exact demos support hidden widget
callbacks, the signed sequence through Summary 2, retained state through
Back and Summary 3, stale UI rejection and a cold reset to 0. Tk is
not timed: its 50 ms polling layer would quantize these measurements.
No visible desktop or physical Android device was tested.

The adapter times three intervals to their validated frames:

- Immediately before the APK pin check and worker process launch to
  the acknowledged Settings 0 frame.
- Immediately before Show summary after two successful increments to
  one validated Summary 2 frame.
- Immediately before Back to the validated retained Settings 2 frame.

Every session opens a fresh worker. Both bundles receive the same
untimed bring-up and two discarded adapter runs before 12 consecutive
paired trials, alternating launch order. No samples are removed
based on their timings. Every sample enforces the full ordered action
labels, restored state, stale click without sending a command, another
increment and Summary 3, normal worker exit/reaping, and another fresh
worker starting at zero. Warmed files and OS caches remain in play;
"fresh worker" does not mean cold machine, and the result includes
Windows startup, immediate scheduling, adapter decoding and checks.

Read the receipts, raw duration rows, medians, median absolute
deviations, ranges, paired deltas and order-specific deltas together.
This is not a visible GUI, application FPS or a general performance
claim. It measures the two published executables, not an attribution
to any of the changes between their source revisions.
