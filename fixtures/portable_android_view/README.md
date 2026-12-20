# Phase 7R: signed portable Android text fixtures

These are ordinary, owned Android SDK Activity APKs with genuine AAPT2
manifests and D8 DEX. Both launchers construct a real TextView using
their Activity as Context and set its text through the
`TextView.setText(CharSequence)` overload. Positive cases also attach the
same object using `setContentView(View)`. They have no permissions, services,
network, stock Android framework binaries, or third-party code.

| Artifact suffix | Guest Activity | Expected snapshot |
| --- | --- | --- |
| literal | `com.example.portableviewliteral.UnicodeScreen` | `Chào thế giới ☀ <tag>& "7R"` |
| resource-a | `com.example.portableviewresource.ResourceScreen` | `Café 58 ☀ <a>& A` |
| resource-b | `com.example.portableviewresource.ResourceScreen` | `Chào 73 ☂ <b>& B` |
| wrong-resource | ResourceScreen | No guest text; the selected resource ID is missing |
| nonattached | UnicodeScreen | No attached view; the guest updates a TextView it never attaches |

Resource A and B have the same generated-call DEX and the same binary
manifest. The DEX uses `getString(I)Ljava/lang/String;` with resource ID
`0x7f010001`, which differs from app label `0x7f010000`. The decoy label is
identical in both and never chosen for guest text. Negative wrong-resource
keeps exactly the same DEX and manifest, preserves the decoy, and leaves out
the selected resource. Negative nonattached keeps the same literal CharSequence
call and manifest but has no attachment call. It is not proof of rendering.

`*-xmltree.txt` and `*-resources.txt` come from independent AAPT2 extraction
and label/resource verification. `*-classes-dex.txt` shows every DEX method,
exact code units, resolved owners/prototypes, frame ABI and Dalvik
instruction counts. These are guest instruction counts, not runtime timing.
`provenance.json` records exact APK/member/tool hashes. Unsigned forms
reproduce byte-for-byte; each signed form is independently verified by
Google apksig as v2-only API 24–27 with zero warnings. The private fixture key
is ephemeral and not included.

These artifact checks do not install or run Android. Any modeled runtime
execution or renderer measurement is reported separately.

## Offline Windows build

Use cached pinned tools and an existing empty output folder. Re-signing
generates a new ephemeral certificate, so the signed file hashes will change
while payloads and deterministic unsigned APKs stay the same.

```powershell
py -3 -B fixtures/portable_android_view/build_fixture.py --jdk 'C:\path\to\jdk' --d8 'C:\path\to\r8lib.jar' --aapt2 'C:\path\to\aapt2.exe' --android-jar 'C:\path\to\android.jar' --apksig 'C:\path\to\apksig-8.3.2.jar' --out 'C:\existing\clean-output' --compare fixtures/portable_android_view
```

## Secondary-DEX launcher control

`portable-view-resource-{a,b}-multidex[-v2].apk` preserves the corresponding
resource APK's manifest and resources. Its `classes.dex` defines only the
inert owned ArchiveMarker. Its `classes2.dex` is the exact original DEX defining
ResourceScreen. Both DEX members and the manifest are therefore
byte-identical between A and B. Only resources.arsc varies; AAPT2 confirms the
same label and different guest string as before. Verify the member map and
apksig receipts in `multidex-provenance.json`. `build_multidex.py` builds this
separate pair from the verified singleton APKs and pinned cached tools.
