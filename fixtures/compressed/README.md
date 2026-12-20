# Compressed APK fixture

`textview-deflate.apk` is an unsigned test archive built exclusively from the project's own
`../textview/textview.apk`. It is intended for host-side runtime tests, not device installation.
Both APK members use ZIP method 8, while the original uses method 0. DEX and manifest bytes
are identical in both archives. The two compressed streams both start with dynamic-Huffman
blocks. Packaging alone does not demonstrate guest execution.

From the project root:

    python fixtures/compressed/build_verify.py

The read-only check validates order, timestamps, sizes, CRCs and each uncompressed byte;
reads each member through Python zipfile and raw zlib using its ZIP local-header offset;
checks the saved report; and compares byte-for-byte regenerated archives. To regenerate the
owned APK, report and vectors intentionally, append `--write`. The reference encoder is
Python 3.12.10 / zlib 1.3.1; another encoder version may choose different valid DEFLATE bits.

`raw-vectors.json` contains standalone raw streams (hex, without zlib or gzip wrappers)
for block types 0 (stored), 1 (fixed Huffman), and 2 (dynamic Huffman). A vector's expected
output is its ASCII unit repeated the recorded number of times. ZIP method 8 can contain any
of these block types; a stored block inside a method-8 stream is not ZIP method 0.
