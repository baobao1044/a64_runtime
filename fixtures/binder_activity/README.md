# Phase 7K: owned bound-service Activity fixture

Package: `com.example.binderactivity`. This is a first-party Java fixture with an exported launcher, a non-exported service in package-private `:worker`, and no manifest permissions. It is not a production APK or evidence of Android compatibility by itself.

- `MainActivity.onCreate` calls the superclass, builds an explicit Intent for EchoService, allocates EchoConnection and requests `bindService(..., BIND_AUTO_CREATE)`.
- `EchoService.onBind` constructs and returns a non-null EchoBinder. The Binder implements transaction 1: enforce the interface token `com.example.binderactivity.IEcho`, read one Java int, write a no-exception marker and the returned int from `EchoBinder.mix(I)I`. Other codes are not all rejected by the Java class: the Android interface query returns the descriptor, and remaining codes go to the superclass.
- The actual `onServiceConnected` callback sends the constant 35, reads the reply, and stores it in `lastReply`. Its static `roundTrip` helper takes a separate request argument. The helper recycles both Parcels in a finally block. The D8 code for `mix` is add-int/lit8 then return, including normal Java signed int wraparound.
- The fixture contains source/bytecode for those paths. The build does **not** execute the callback, diagnose Binder behavior on Android, or launch or measure any app. See the separate phase report for what the Windows runtime actually executes.

## Evidence
- `binder-activity.apk`: unsigned; rebuilt twice and compared byte-for-byte.
- `binder-activity-v2.apk`: v2 only, signed with an ephemeral test key; the two archives have byte-identical manifest, DEX and resource entries.
- `provenance.json`: SHA-256 for both artifacts, every entry, and four build tools; apksig verification of the signed APK with API range 24 through 27.
- `AndroidManifest.bin`, `dump-xmltree.txt`: exact AAPT2 manifest and independent AAPT2 dump, checked for both APKs. DEX 035 was produced using D8 min API 21; manifest min SDK is 24.
- `classes-dex.txt`: all 11 owned methods, including exact 16-bit code units, code-unit offsets, register counts and resolved references. The small decoder only handles this fixture's instruction set and is independent of the Rust runtime. Try counts are included; it is not a full exception-table decoder or Android verifier.

## Offline reproduction (Windows)

From the project root, supply an existing **empty** output directory, JDK 25.0.5 and the four cached files of the exact hashes in provenance. The script never downloads packages. It compares the new unsigned build to the original and re-signs using a fresh, temporary certificate; the signed file and certificate hashes will therefore differ.

```powershell
py -3 -B fixtures/binder_activity/build_fixture.py --jdk 'C:\path\to\jdk' --d8 'C:\path\to\r8lib.jar' --aapt2 'C:\path\to\aapt2.exe' --android-jar 'C:\path\to\android.jar' --apksig 'C:\path\to\apksig-8.3.2.jar' --out 'C:\existing\clean-output' --compare fixtures/binder_activity
py -3 -B fixtures/binder_activity/inspect_dex.py fixtures/binder_activity/binder-activity-v2.apk
```
