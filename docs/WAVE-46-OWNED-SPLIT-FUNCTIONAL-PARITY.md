# Owned split output, order and restart

This tests the exact public Wave 44
(`1c0fd87a0bf639eec38c3ccd8b1413e39d389b32`) executable and library.
The six unmodified APKs are the existing `signed_code_splits` and
`signed_asset_splits` cohorts, with their original signature and byte
pins. The cohorts are intentionally separate: their package IDs and
common signers are different. The two alternatives within each cohort
share a split name and are used one at a time. No resource table
overlay, installation or Android PackageInstaller behavior is tested.

The existing tests already establish basic in-process code and asset
selection plus single CLI cases. Newly covered on Windows x64:

- Separate exact CLI invocations exercise both orders of each D8
  provider and switch 42 → 99 → 42 → 99 → 42 with the same signed code
  base. The checked-in ordinary Java source is also recompiled and
  run on the hosted JVM as an independent arithmetic oracle. A lone
  genuine code base fails with the existing missing-feature outcome.
- A separate signed data cohort reads both the stored base text and
  the DEFLATE feature text. Both text and the corresponding owner
  indices must be correct in both input orders and after switching.
- In a new, explicit test-only composition, the existing signed
  asset API's actual returned base and selected feature buffers are
  copied to ordinary guest memory. A real Clang-compiled AArch64
  byte-total function reads both; the base total remains 2289 while
  A and B produce 2531 and 2532. Both orders and returning to A are
  tested with one retained DBT engine, then in a second fresh host
  process. This is arithmetic on the actual selected text, not an
  Android guest asset API.

The portable Linux job only reads exact ZIP members and actual
`apk-splits` manifest identity/order; it does not exercise Windows
CNG signature checks, signed dispatch, or signed asset-to-guest
handoff. There are no changes to runtime, split membership, signature
validation, or existing fixtures. No arbitrary packages, Android
device, graphics driver, installation or resource overlay is covered.
