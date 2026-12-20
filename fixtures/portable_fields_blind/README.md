# 7P independently precommitted Activity package

The test APK was built outside the checkout and its whole-file SHA-256 was committed in the work conversation before the runtime lead identified the frozen core RLIB. No source, pathname, class, package, method sequence, or expected value went to the runtime authors before freeze. The linked test harness did not rebuild or edit the core or change the normal CLI allowlist.

The archived APK is one first-party project-owned, v2-signed single-DEX Android package. Its binary manifest names the Activity; the frozen library authenticates the package, checks its authorized byte hash, resolves the manifest launcher, models the public Activity constructor and onCreate(null), and runs report() on that same modeled instance. The two report results are compared to an independently compiled JVM -Xint oracle using tiny Activity/Bundle test stubs. The source and DEX listing show allocation, default instance fields, object aliases, guest virtual/static calls and signed-int wraparound. Unsigned input, one-byte payload mutation, wrong pin and insufficient fuel must yield only terminal errors. The original APK, not a rebuilt one, is required for replay.

Run from this directory on the on-record Windows/Rust toolchain:

    py -3 -B tamper.py
    py -3 -B prove.py --core <path-to-the-lead-frozen-rlib> --sha256 <frozen-rlib-SHA-from-blind-proof.json>

prove.py reads the exact frozen RLIB and checks its hash before and after linking the small separate executable; it writes blind-proof.json only on success. APK signing produces a fresh certificate on any rebuild; build-blind.py in a separate scratch directory tests deterministic unsigned APK reconstruction, not equality to the committed signed bytes. No private signing key is included. Raw runtime output, proof pins and reference stdout are in the JSON. Real Android/UI reference is explicitly NOT RUN: no device installation, setup, sign-in, screen automation, framework rendering, Android Binder/ART, or vendor apps were exercised.
