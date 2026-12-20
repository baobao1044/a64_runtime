# Phase 7L: Windows proof of owned guest onTransact dispatch

From the project root with the current release executable built (Windows, Python 3.11+, standard library only):

    py -3 -B fixtures/binder_on_transact_process/oracle.py
    py -3 -B fixtures/binder_on_transact_process/probe.py --save

Drop --save to run without replacing windows-proof.json. The report contains actual subprocess output, matching expected DEX paths, the runtime SHA-256, and fixed inputs. The standalone oracle requires neither an emulator binary nor an SDK.

The oracle pins the APK, compiled classes.dex, and the earlier AAPT2/D8 fixture listing. It independently extracts onTransact and mix from that listing, confirms their unique full code-unit sequences and declared sizes in the packaged DEX, follows raw conditional branch offsets, and checks invocation names against the owned fixture. Ordinary code-1 input has 13 outer instruction offsets and reaches enforceInterface, readInt, writeNoException, mix and writeInt. The distinct empty descriptor transaction has six offsets and reaches writeString without reading an integer or calling mix. The signed 32-bit result uses the literal compiled into the nested mix method. A debugger receipt lists outer PCs only, not the nested mix PCs.

The subprocess probe verifies both result/trace shapes over anonymous stdin/stdout pipes in two concurrent Windows children. Missing and wrong tokens, wrong code, a descriptor code with a nonempty CALL payload, and a disconnected call must emit only REJECT. Disconnect/reconnect preserves sequence; one child's unexpected EOF does not stop the other. The non-trace CLI must retain its existing RESULT output with no extra receipt. Unsigned and one-byte-tampered archive controls fail before READY with signature errors; the tampered input is a disposable local copy, never an edit to the signed fixture. All owned children are reaped.

The guest PCs are runtime-reported and compared to the independent oracle, not gathered by external debugging instrumentation. This proves a narrow modeled Binder/Parcel path for the owned fixture, not Android kernel Binder, framework callbacks, app UID isolation, or support for Chrome or Roblox.
