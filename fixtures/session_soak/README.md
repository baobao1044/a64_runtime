# Four-process Windows signed APK fixture soak

From the project root with the local offline release build already present:

~~~powershell
python -B fixtures/session_soak/probe.py
~~~

The harness runs up to four console-hidden copies of the same local
apk-click-session-verified CLI, each with the same checked-in pinned signed D8
click APK. The child processes and their stdin/stdout/stderr pipes are owned by
the harness, not global Windows input. No window, installation, network
request or environment configuration is used.

The sessions establish different guest labels (0, 2, 4, 6), then stay live
and quiet for a measured 25 monotonic seconds with no commands to any child.
A wrong-view event in each session confirms its pre-idle label stayed intact.
During a staggered group of correct clicks the first child pauses. Two clicks
on that first session are dropped while the other three advance. After
resume, two correct clicks advance that first session from 0 to 2; the final
four labels are 2, 5, 7 and 9. All protocol lines must match exact expectations
for that child. Quit must yield EOF, no extra output, and exit code zero for
all four children. A failing run closes or terminates only its own children.

windows-proof.json records actual monotonic offsets, labels, process exit codes
and this machine's measured checkpoints. It samples working-set bytes and
accumulated CPU time via Win32 only for its own still-live child process
handles. These snapshots include process/runtime/library working set and may
include shared pages. A zero CPU delta only means the platform counters
showed no increase between samples. No exhaustive leak detection is claimed.
This is a short stability check of one signed fixture, not a long-run Android
app, emulator sizing recommendation, performance/FPS benchmark, or Roblox
compatibility result.
