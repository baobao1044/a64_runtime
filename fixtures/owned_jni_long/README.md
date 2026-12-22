# Private owned JNI jlong connection

This ignored library unit test joins two independently pinned, owned inputs:

- a **separate** D8-compiled, unsigned DEX control that declares the original
  private static `HarvestActivity.estimate(int,int):long` ABI and calls it
  from its own `relay(II)J`; its archive has no native library;
- the unmodified 4,096-byte ARM64 library extracted from the
  [original signed Garden Tally APK](https://github.com/baobao1044/a64_runtime/actions/runs/50995929153/artifacts/17521135330),
  SHA-256 `b098bf30d3bb4f3f1601b6486907f320f8f98bdf858663bc876749c022b5b3b4`.

The private `cfg(test)` binder recognizes only the exact normal DEX method
declaration, callsite, class and integer arguments in that compiled witness.
It resolves the original export through the existing checked guest ELF linker
with stock imports, calls the original function through the guest JNI bridge,
and returns the real X0 value to the DEX interpreter as its wide call result.
The unchanged DEX `move-result-wide` and `return-wide` carry it through the
compiled caller. Predicted text: `35|10001100000|-14|2:1411165408|-1:-14|42`.
The first three calls intentionally differ; the last is a second small result
from the same method. Exact input pairs, native retirement and fallback/JIT
counters are measured. Backend counters are from an independent same-leaf
replay, not extra DEX calls.

The default development probe on the **same control bytes** still refuses
`ACC_NATIVE` before and after the private test, with no preview. The ordinary
binary repeats that refusal without the test binding compiled in. An
insufficient combined budget retires only 7 guest instructions inside the
first native call, without handing a result to DEX or publishing a preview.
A new independent test instance succeeds. This is **not** rollback of a live
Android session, Java `System.loadLibrary`, general JNI support, public APK
admission, or proof that the original signed Garden Activity runs.

Both fixture bytes are verified before the driver passes them into the ignored
unit test. No package is re-signed, no imports are added to the runtime, and
nothing is installed on a device.
