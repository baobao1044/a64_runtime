# Wave 32 integrated test scope

Wave 32 selectively transplants the **seven exact Rust test-module changes**
from Wave 25 (`e83bb3644c2a776a712cf94e05314d4da380a9c9`) onto Wave 31
(`d0ff443aca5dd0dfb3db957442b21a4983b87ed4`). Every edited file had the exact
Wave 25 preimage before transplant, and its code before the test module is
byte-identical. No application, production, package admission, or crypto
implementation changed. Wave 25's historical job and obsolete counts are
not copied.

CI builds and runs the full Release library suite on the exact Wave 31 parent
and the consolidated commit, separately on Windows x64 and Linux x64. It
compares every test identity and status. The historical 23 Windows-CNG
tests must still **run and pass on Windows** and have an explicit CNG reason
when ignored on Linux. No other test may be newly skipped. The two unchanged
external owned-APK fixture gates and the three compiler-driven graphics tests
are accounted for independently; the latter run in the graphics job.
Two standalone portable tests run on both platforms and five platform-negative
controls run on Linux. This is test scoping, not enabling signed APKs on Linux.

Separate jobs verify the exact signed Settings APK through the Windows adapter
and **withdrawn** Tk widgets, including Back, stale routes and cold reset;
run the real owned synchronous pthread TLS fixture on both hosts; and replay
the same compiled AArch64 ELF on the historical texture baseline and this
candidate while retaining the Wave 27–29 GLES controls. Windows native CPU
translation and the Linux interpreter are recorded separately from software
graphics. No visible GUI, Android device, ANGLE, or general APK support is
claimed. Pocket Rally's previously measured DEX-link blocker is unchanged
and is not reclassified or patched by this integration.
