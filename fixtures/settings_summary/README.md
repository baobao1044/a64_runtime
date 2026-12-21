# Owned two-screen qualification input (source only)

Build once with JDK 17, Gradle 8.7 and Android SDK platform 35:
`gradle assembleDebug` from this directory. Preserve the resulting debug-signed
APK in build/outputs/apk/debug. Record its exact filename, SHA-256 and signing
certificate (apksigner verify --print-certs) before inspecting its DEX or
running the baseline. Use that identical file for each later gate; rebuilding
with a different debug key is not the same comparator.

## Acceptance sequence (expected, not measured)

1. Cold launch: Settings, numeric value 0, buttons Increment and Show summary.
2. Tap Increment twice: value becomes 1 then 2.
3. Tap Show summary: the explicit non-exported second Activity displays exactly
   "Summary: 2" from its Intent extra.
4. System Back returns to Settings with value 2 in the live first Activity.
5. Finish the task and cold launch: value is 0.

Record the first actual interpreter diagnostic with the SHA, command, host,
and last observed state. Do not change the APK to move the failure. If the
transition is supported, independently check stale input, budget rollback and
fresh-session isolation. Do not equate host preview with Android execution.
