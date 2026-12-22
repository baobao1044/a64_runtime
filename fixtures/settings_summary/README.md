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

## Hosted Wave 2 baseline

The branch-scoped workflow uses only the runner's existing Android platform 35,
Build Tools 35.0.0 and JDK 17 for packaging. It generates the manifest metadata
normally merged by Gradle in temporary files without editing these Activity
sources. A new test-only key signs the fixture and is not retained or uploaded.
The build job publishes the signed APK, the independently recorded SHA-256 and
signing verification before the runtime job starts. Do not rebuild or re-sign
when comparing with an existing qualification result.

A separate job checks out exactly Wave 1 (`5bb0e33`), verifies the downloaded
bytes against that build pin, and runs only the signed input worker's startup.
An ordinary compatibility stop is valid baseline evidence, not a successful
app run. Neither the expected navigation/Back sequence above nor any Android
device or GUI test is run by this workflow.

## Wave 3: separate AGP comparator

The Wave 2 signed APK and its admission-stop evidence stay attached to
[run 50846215728](https://github.com/baobao1044/a64_runtime/actions/runs/50846215728).
The Wave 3 branch uses normal AGP `assembleDebug` on the unchanged app source,
checks ZIP structure, CRCs, alignment and signing, then records a distinct
APK hash before testing on the same unchanged Wave 1 Windows runtime.
It does not re-create, edit, replace, or re-sign the Wave 2 artifact.
The runner uses the SDK and license setup already present; it does not
install SDK components or accept new terms. No debug signing key is uploaded.

## Wave 4: immutable before/after comparison

The Wave 4 Windows workflow retrieves the original signed AGP artifact from
[Wave 3 run 50858470631](https://github.com/baobao1044/a64_runtime/actions/runs/50858470631),
without rebuilding or re-signing it. It checks the known size and SHA-256 before
and after invoking each runtime, compares the same signed input command, and
records the two results. It tests startup only; it does not send clicks, exercise
navigation, or run on Android.

The portable slice accepts an explicit DEX int value for each declared public
static int and initializes a fresh set of slots per execution. Only scalar
`sget` can read them. Static writes, executable class initializers, other
static field kinds, and omitted/default initializers are still unsupported.

## Wave 5: bounded Intent extras

The same Windows startup comparison uses the untouched Wave 3 signed AGP
artifact, Wave 4 as its baseline, and the Wave 5 runtime as candidate.
Component tests exercise a real guest-created empty Intent, exact virtual
integer put/get methods, and fluent receiver identity. This models neither
Activity launch Intents nor Activity transitions, layout, or navigation.

## Wave 6: explicitly bound Activity launch Intent

The same Windows startup comparison keeps the untouched Wave 3 signed AGP
artifact and uses Wave 5 for its baseline. The component tests use an
explicitly supplied, VM-local Intent for each Activity instance; there is no
global default or synthesized Intent for unbound starts. A verified public
guest override takes precedence over the inherited framework method.
This does not implement Activity navigation or change signed APK admission.

## Wave 7: bounded portable StringBuilder

The same untouched Wave 3 APK is compared against Wave 6 in Windows Release.
The new component tests exercise actual guest builder allocation, exact
append overloads, fluent identity, UTF-16 bounds, and immutable String
snapshots. The component's expected `Summary: 2` value is not a rendering
or navigation result from the signed two-screen app.

## Wave 8: explicit Intent target metadata

The Windows Release comparison reuses the original signed Wave 3 APK at
SHA-256 `0aaed041ef79486c8eb000faa1540dcb685ac2dc7012af878cbc4190ec415dd9`
and compares against Wave 7. Compiled `SettingsActivity.onClick(View)` loads
the `SummaryActivity` class at code-unit PC 28 and invokes
`Intent(Context, Class)` at PC 30.

The portable VM supports capturing a linked guest Activity class as explicit
destination metadata on a new Intent, with a live initialized guest Activity
as the context. A class token is not a public reflection API, an authenticated
manifest component, or approval to dispatch. The no-argument constructor
still creates an Intent without a target; integer extras do not change it.
`startActivity`, Activity transitions, and Android rendering remain outside
this slice. The comparison tests signed startup only, not the two-screen flow.

## Wave 9: scoped Activity.startActivity dispatch

The Windows Release comparison reuses the same signed Wave 3 APK and checks
Wave 8 against the Wave 9 candidate. In the original DEX, the compiled
`SettingsActivity.onClick(View)` invokes inherited
`startActivity(Intent):void` at code-unit PC 40.

The portable model recognizes only the exact Activity method and checks the
guest receiver and Intent kind. A genuine public guest override can run; the
inherited framework call still fails closed. A DEX-linked destination is not
enough to launch it: the signed input path supplies only the launcher, and
the input session has no transactional Activity stack. No admission checks
were changed. Startup comparison does not exercise clicks, navigation, Back,
or Android rendering.

## Wave 10: bounded LinearLayout widget state

The Windows Release comparison reuses the same signed Wave 3 APK, with
Wave 9 as its baseline. Original `SettingsActivity.onCreate(Bundle)` calls
`LinearLayout(Context)` at code-unit PC 5, `setOrientation(I)V` at PC 9,
and `addView(View)V` at PCs 22, 45, 69 and 93.

The portable model can build an in-memory LinearLayout in the current
Activity context. It defaults to horizontal and supports both documented
[orientation values](https://developer.android.com/reference/android/widget/LinearLayout.html#attr_android:orientation).
Initialized views are added in order, with a shared view budget and parent
checks. A view cannot be reparented or made its own ancestor. The existing
single-leaf frame is not a LinearLayout renderer; attaching a layout as the
content root is still explicitly unsupported. Navigation and signed APK
admission are unchanged.

## Wave 11: resource-backed TextView.setText(int)

The Windows Release comparison uses the original signed Wave 3 APK and
Wave 10 as the baseline. In the original `SettingsActivity.onCreate(Bundle)`,
the `sget` at code-unit PC 17 loads `R.string.settings` (0x7f010000), which
`TextView.setText(I)V` consumes at PC 19.

The portable model treats the int as an exact resource ID, not decimal text,
as specified by [TextView.setText(int)](https://developer.android.com/reference/android/widget/TextView#setText(int)).
The signed worker supplies the authenticated package table through its
existing path. Lookup uses the existing bounded default-string and alias
rules, caps direct resource writes at 64 per event, and changes text only
after successful lookup and validation. A missing table, missing ID or
wrong resource value type fails without
changing the current view. The `CharSequence` overload, layout rendering
limits, Activity navigation and APK admission are unchanged.

## Wave 12: portable Integer.toString(int)

The Windows Release comparison reuses the original signed Wave 3 APK and
Wave 11 as the baseline. In the original DEX, the exact static
`Integer.toString(I)Ljava/lang/String;` call is at code-unit PC 36 in
`SettingsActivity.onCreate(Bundle)` and PC 14 in `onClick(View)`.

The portable model formats one signed 32-bit integer in decimal and stores
the immutable result in the existing bounded string arena. Component tests
consume the real guest result, including negative values and int boundaries.
No other Integer APIs, layout rendering, Activity navigation or APK
admission changes are included.

## Wave 13: typed TextView instance fields

The Windows Release comparison keeps the original signed Wave 3 APK and
uses Wave 12 as the baseline. In the original `classes2.dex`, exact field
`SettingsActivity.value:Landroid/widget/TextView;` is written by
`iput-object` at code-unit PC 30 of `onCreate(Bundle)`; `iget-object` reads
it there at PCs 32 and 43 and in `onClick(View)` at PC 10.

An owned instance field with this descriptor can hold null or an initialized
modeled TextView, including a Button subtype from the active view scene.
The exact field remains independently typed and resolved to its guest
declaration. Button fields keep their narrower type. No layout-root
rendering, navigation or signed APK admission behavior is added here.

## Wave 14: bounded host Settings scene and private input

The Windows Release comparison uses the same signed Wave 3 APK and Wave 13
as its baseline. It exercises the existing verified input command, not an
Android device or compositor. A supported layout root is one vertical
LinearLayout with ordered initialized TextView/Button children. The worker
uses their actual guest-written text and issues distinct per-session action
identities only for attached Buttons with real listeners. The layout FRAME's
header marker is not a clickable identity. The original single-Button
FRAME and CLICK behavior stays unchanged.

The comparison requires the guest's Settings, 0, Increment, and Show summary
rows in order; real Increment callbacks must reach 1 and 2. It verifies
fuel-failure rollback, Show summary rejection without a transition,
and stale-action rejection after a new cold launch at 0. The preserved SVG
is the real first host frame with private action attributes removed.
Inherited Activity navigation, Back, and Android composition are not added.

## Wave 15: bounded in-package forward transition

The Windows Release comparison preserves the Wave 14 behavior on the
original signed Wave 3 APK, then exercises the Wave 15 forward path. The
worker derives permitted destinations only from its authenticated binary
manifest: enabled, direct, package-local Activity declarations without
unmodeled process or permission overrides. Alias names do not qualify.
A target must also resolve to a concrete owned Activity in the linked VM.

From the current retained callback, an explicit Intent can stage one
destination. The source scene remains live until the real target constructor
and onCreate complete within remaining guest fuel and an initialized,
attached TextView can be rendered. The target reads its bound Intent;
the host does not synthesize Summary text. Failure leaves the original
scene and actions intact. Commit revokes the old actions and presents the
read-only new frame. The comparison checks Summary: 2 after two increments
and Summary: 0 on a fresh independent process. It archives only sanitized
host SVGs. This slice does not implement Back, Android composition,
external/implicit delivery, or an Activity stack.

## Wave 16: retained host Back

For this two-scene owned slice, forward navigation retains one validated
post-callback Settings execution, including its actual objects and fields.
The private `BACK <current frame header>\n` command restores that scene
instead of calling guest code again. Back validates the snapshot before
commit and returns a fresh frame header and action identities. A stale
header, an action token in place of a header, or Back without a saved scene
does not change the live frame. There is no general Activity stack or
Android lifecycle emulation.

The original signed APK comparison covers Settings 0→1→2, actual Summary: 2,
Back to retained Settings 2 with zero guest steps, a real Increment to 3,
actual Summary: 3, and a second Back to 3. A new worker starts at Settings 0
with no saved scene and rejects the previous worker's actions. The
comparison saves only sanitized host SVGs.

## Wave 17: bounded Windows session repeat and isolation check

This test-only check builds the unchanged Wave 16 Windows x64 executable and
reuses the original signed Wave 3 APK. Two rounds each run 1, 2 and 4
independent private worker processes. Active instances use distinct counters
and make repeated real Summary/Back transitions. Checks cover scene isolation,
old and foreign action rejection, and cold restart at Settings 0. A separate
two-process interleaving leaves A at Summary: 2 while B boots at 0 and reaches
Summary: 1; A goes Back and closes while B stays on its own scene and can
still go Back and increment. Reports
contain bounded command counts, expected rejects, failures, and observed
protocol round-trip timing, never live routing identities or raw worker logs.
This is a repeat check at at most four isolated host processes, not a
throughput benchmark, an Android-device run, or a vendor-app test.

A separate non-gating Windows job runs the unchanged Wave 16 Release
library tests, omitting platform-specific ignored tests as usual. The
library suite includes owned loopback-only fixtures; it neither runs vendor
APKs nor installs or attempts the live ANGLE integration dependencies.
