# Exact public Wave 54 runtime proof

Wave 55 is a test-only workflow. Every measured binary, release library test
and compiled guest test runs from a separate, clean checkout of exact public
Wave 54 `cc5757580b562af9785b82ac7fd7a0374420b680` (Git tree
`046da103d82e05b10a3110993b1843e125af9ede`). The workflow does not publish
a new demo ZIP, release, or executable. The prior Wave 37 demo is unchanged.

The Windows x64 and Linux x64 jobs run the locked Release library suite and
preserve exact passed/failed/ignored counts, requested skip reasons and
identities. Exact current owned guest coverage includes separate ELF PT_TLS
and TSD, actual combined TLS/TSD, the unmodified original pthread_once caller,
software EGL/GLES ClearColor and texture pixel readback, typed glUniform1f
state and sinf register ABI, compiled UXTW/SXTW arithmetic/array calls, and
named dup plus the original routed syscall(23) control. Current fixture
builders and witnesses are reused directly, rather than passing newer code
off as an older historical comparison. Native and reference interpreter
counts are reported separately; no ANGLE, driver or device proof is claimed.

The separate Windows job builds a worker for testing only. It uses the
original signed 10,359-byte Settings APK from Actions artifact `17462832469`
(run `50858470631`), pinned to
`0aaed041ef79486c8eb000faa1540dcb685ac2dc7012af878cbc4190ec415dd9`.
The real worker and withdrawn Tk exercise Settings 0→1→2, Summary 2,
Back/2, retained increment to 3, Summary 3, stale callback checks, clean
shutdown, and a cold Settings 0. A withdrawn window is not a visible desktop
or Android device test. The signed Settings and two positive signed JNI
controls run only on Windows; Linux in this matrix covers the portable
library and native guest reference path and does not exercise Windows CNG
package verification or the Windows frontend.

Only proof JSON and logs are retained as CI artifacts. No APK or worker is
repackaged. The original signed Settings APK remains separate.
