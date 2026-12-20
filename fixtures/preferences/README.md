# SharedPreferences counter APK

First-party, unsigned and deterministic Android APK targeting API 28 (minimum 21).
It contains two uncompressed entries: a binary AndroidManifest.xml and classes.dex
(DEX 035). No system image, signing material, native libraries, network permissions,
Google services, or third-party APKs are included.

`com.example.preferences.MainActivity.onCreate(Bundle)` calls the superclass, opens
private preferences `counter`, reads integer `launches` with default 0, adds 1,
and writes the result through `edit().putInt(...).commit()`. It turns the new
integer into a string, sets it on a TextView and attaches the view to the activity.
The Android API returns a boolean from commit; the guest consumes but does not
branch on it. A failed write must therefore be detected by launching twice against
the same store, not by trusting the first frame. Starting with an empty store, the
observable contract is **1**, then **2** after a new launch; a separate empty
store should show **1**. This is a test oracle, not a claim of execution here.

The activity method uses nine registers (v7=this, v8=bundle) and has no branching.
The constructor is two instructions and onCreate is twenty-two. `verify.py` pins
and independently checks the complete instruction stream, registers, method owners,
descriptors, and dispatch kinds with optional Androguard 3.3.5. No symbol or string
is loaded from an existing Android SDK.

Commands in this directory:

    python -B build_fixture.py
    python -B verify.py
    python -B verify.py --androguard

Only the last command needs Androguard 3.3.5 on the Python path. Expected SHA-256:
`2284bace661ec440b52be7e6162e6727bc79027a5fde27a6b10aade1bb67663c`.
Reproducibility and independent static validation establish the contents of the
APK, **not** Android installation, successful writes or actual UI execution.
