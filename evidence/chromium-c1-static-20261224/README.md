# Chromium C1: static ContentShell evidence (2026-12-24 UTC)

**Result:** official APK v2 signature verification and independent raw AXML
structural inventory succeeded on the identical pinned ContentShell. The
complete Windows manifest-summary gate remained **partial**. No Chromium
process, Activity, renderer, device or browser page was run.

This note records observations; it is not a runtime admission decision, a
signature trust policy, or a claim of Google Chrome compatibility.

## Input identity

| Field | Observed value |
| --- | --- |
| Artifact | Chromium Android_Arm64 snapshot 1782129, ContentShell.apk |
| Chromium source revision | `55021596d79ce69b12f9a5001f412ad14ba3fdb0` |
| Immutable archive generation | `1798140033699255` |
| Archive bytes | 450,437,373 |
| Archive MD5 (base64) | `U3/MvtBuAncr1XK68/jW0g==` |
| Archive SHA-256 | `fb9e922536593bae7cc683942e8dae8fba9add22fa3040f8fb512890b5882040` |
| Selected APK bytes | 265,674,259 |
| Selected APK SHA-256 | `7a49eb88c469a8ca64da223f14bff97ff46befb217ef93299332d656b253a444` |
| Selected outer ZIP member CRC-32 | `977d9982` |
| AndroidManifest.xml bytes | 15,292 |
| Raw manifest SHA-256 (separate inventory) | `897a7f7e9df860274152c7e2bffc87465da90fda0793815c97ac6226c377fa98` |
| Raw manifest ZIP CRC-32 (separate inventory) | `a910538c` |

Official snapshot revision record:
[REVISIONS](https://storage.googleapis.com/chromium-browser-snapshots/Android_Arm64/1782129/REVISIONS).
The GCS CRC32C was not independently verified. Other outer archive members
were not opened in the selected-only Windows or raw-manifest inventories.
This is a Chromium development snapshot, not a Google Chrome release.

## Hosted Windows verification history

All three workflows were one-shot, isolated branches, each with sole parent
`068765c1b2d32ceaf79745c6cf5cea16f4351a56`. Their commits contain one new
workflow only, not a runtime change.

| Attempt | Exact commit and run | Observed result |
| --- | --- | --- |
| 1 | [2311dcdf](https://github.com/baobao1044/a64_runtime/commit/2311dcdf53a3914b1aab36c2d821a22ffeaa4901), [51670778794](https://github.com/baobao1044/a64_runtime/actions/runs/51670778794) | STOP `AAPT2_VERSION_FORMAT`, before download |
| 2 | [b726cbfd](https://github.com/baobao1044/a64_runtime/commit/b726cbfd49c29e128d475554767dfa0cf6017d9a), [51678394537](https://github.com/baobao1044/a64_runtime/actions/runs/51678394537) | AAPT2 version, download, hash and inventory passed; STOP `SIGNER_DIGEST_COUNT` while summarizing official verifier output |
| 3 | [5e9b7035](https://github.com/baobao1044/a64_runtime/commit/5e9b703520d3931ca87393ae8bf27d9724da30ae), [51680094099](https://github.com/baobao1044/a64_runtime/actions/runs/51680094099) | Official v2 signature and selected manifest fields verified; final STOP `MANIFEST_FIELD_FORMAT_PARTIAL`, exit 1 |

Attempt 3 used the hosted Windows x64 runner image 20261213.340.1,
Python 3.12.10, JDK 21.0.13.1, preinstalled Android Build-Tools 37.0.0,
apksigner 0.9, AAPT2 2.20-15087165 and curl 8.21.0. It used the unchanged
APK with official signature verification (`-Werr`, exit 0); no APK was
installed or executed. Both archive and selected APK SHA-256 matched
before and after the tools. There were 1,127 APK entries, 4 DEX entries
and 3 AArch64 ELF headers; these counts do not imply code support.

| Signature field | Official verifier report |
| --- | --- |
| Signer count | 1 |
| v2 | true |
| v1, v3, v3.1, v3.2, v4 | false |
| Signer certificate SHA-256 | `32a2fc74d731105859e5a85df16d95f102d85b22099b8064c5d8915c61dad1e0` |

This is verification of the pinned bytes and reported signer certificate,
not an independent publisher-trust or runtime authorization conclusion.

| AAPT2 manifest field | Observed result |
| --- | --- |
| Package | org.chromium.content_shell_apk |
| Version code / name | 1 / 9999.0.9999.9999 |
| Min SDK / target SDK | 29 / 37 |
| Expected launchable activity reported | true |
| Printed namespace declarations | 0 |
| Printed Android URI attribute records | 145 |
| Printed uses-permission records | 14 |
| Direct activity/service/isolated service counts | unknown (null) |

The incomplete fields are why the workflow did not declare full PASS.
The reported launcher is metadata; neither launch nor process isolation
was tested.

## Independent raw manifest structural observation

A separate private, reviewed, read-only Dot Cloud Linux inventory on the
exact same verified archive and selected APK returned
`PASS_STRUCTURAL_INVENTORY_ONLY`, exit 0. It used only the original
AndroidManifest.xml member for bounded structure inspection; no other
inner member data was opened in this pass. Pre/post file hashes were
unchanged and the temporary inputs were removed. This observation was
independently reviewed from its bounded result receipt, not re-executed.
The inventory is a private receipt, not a fourth Windows CI run or a
published reproducible tool.

| Raw field | Count |
| --- | ---: |
| START_NAMESPACE chunks | 0 |
| END_NAMESPACE chunks | 0 |
| START_ELEMENT / END_ELEMENT chunks | 71 / 71 |
| Android expanded-URI attribute records | 145 |
| Attributes without URI | 3 |
| Total attributes | 148 |
| Child chunks | 144 |
| UTF-16LE string-pool entries | 126 |
| Resource-map entries | 28 |
| Maximum element depth | 5 |
| Maximum namespace depth | 0 |

The raw result agrees numerically with the official AAPT2 decoded
namespace and URI-attribute counts. Earlier A64 static inspection of the
same selected APK stopped with `undeclared namespace URI`. These
observations establish the input representation and explain the reported
static refusal; they do not establish a complete manifest semantic
interpretation or a runtime permission decision.

## Boundaries

- No full ChromePublic or Google Chrome execution, application launch,
  browser rendering, service isolation, Android reference-device test,
  or owner-PC test.
- No production or main-branch change attributable to this C1 static work.
  At report preparation, `main` was `01cfaad0c08a72f194cb43b976e2512fadff2399`
  and the evidence branch was `068765c1b2d32ceaf79745c6cf5cea16f4351a56`.
- No APK, raw manifest, certificate subject, private raw tool output or
  other snapshot members redistributed.
- A static verification receipt does not substitute for the runtime's
  own validation or authorization. The actual Chrome execution milestone
  remains open.
