# Owned Unicode board: exact text, not glyph appearance

Earlier tests separately cover signed BMP Vietnamese text, synthetic
supplementary scalars, and the ASCII Settings Tk flow. This
new ordinary SDK board checks a combined independently authored case:
a precomposed Vietnamese phrase from `resources.arsc`, its equivalent
decomposed spelling as an inline binary XML value, and two D8 string
literals. The two Vietnamese values differ in code points and raw
UTF-8 even though NFC proves equivalence. The strings include a
supplementary rocket and literal XML metacharacters; one DEX row puts
the rocket at the 36-scalar line boundary.

| Source | Unicode scalars | UTF-16 units | UTF-8 bytes before display wrapping |
| --- | ---: | ---: | ---: |
| ARSC composed phrase | 16 | 17 | 23 |
| AXML decomposed phrase | 20 | 21 | 27 |
| DEX literal with quotes | 15 | 16 | 20 |
| DEX wrap boundary | 37 | 38 | 40 |

The build uses a preconfigured official hosted Android SDK/JDK and
ordinary AGP debug build with an isolated runner-local signer. Existing
SDK agreements are checked, not accepted. It records the exact
compiler pool encodings, length words and SHA-256 before running any
signed host worker. No SDK installs, signer export, changes to old
fixtures, pin overrides, or runtime/admission edits are needed.

Two Windows jobs build exact public Wave 37 and Wave 44 from source and
read the same separately pinned, independently verified APK through
`apk-portable-input-verified`. The test proves real SVG byte framing,
escaping, and exact text from boot and a state-only read. It then
renders that actual parsed frame with the existing Tk widget-rendering
method in a withdrawn window; it does not pass a new APK through the
product's existing pinned selector. It asserts widget text rather
than a screenshot. Linux separately links the real DEX and decodes the
real resources and layout; it does not claim the Windows signed APK
worker, visible Tk, Android OS UI, font parity or pixel equality.
