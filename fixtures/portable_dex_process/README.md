# Phase 7O: two signed DEX packages versus an independent JVM

On the configured Windows x64 host, from the project root:

    py -3 -B fixtures/portable_dex_process/jvm_oracle.py
    py -3 -B fixtures/portable_dex_process/probe.py --save

The first command recompiles the two pinned pure-Java sources and a small independent runner into a temporary private directory. It runs the local pinned Temurin JDK 25.0.5 in interpreted mode, not Android. No network, Gradle, device, SDK, or package install is needed by this probe. The second command needs the project's current release executable. Omit --save to replay without replacing windows-proof.json.

The comparison checks 17 inputs per package, including the exact Alpha sign split, Beta threshold 2/3, and signed 32-bit overflow in both packages. JVM results are the numeric oracle. A separate reader binds the earlier pinned DEX listing to each APK's actual method code items using DEX class-data offsets and walks the fixture's known branches and call graph without computing arithmetic outputs. It checks exact instruction counts, constructor/static calls, both Alpha virtual overrides, and Beta's inherited override on a distinct receiver class. Beta's two-argument Arithmetic.combine call is a separate class, not a special entry shortcut.

Exact required budgets pass and one fewer step fails without publishing dispatch prefixes or results. Each unsigned and one-byte modified APK is rejected before a result, and a different signed project-owned APK is rejected by fixture pinning. The ordinary JVM can execute Math.abs; the bounded DEX CLI safely refuses that external method, rather than silently emulating or returning a value. Invalid input/fuel and a host attempt to name a different entry also fail. The JSON records actual positive traces and refusal diagnostics, release/APK/DEX/tool hashes, and JDK version.

This exercises a typed guest interpreter for two owned single-DEX APKs under Windows. It does not verify Android installation, other apps, JNI, framework features, multiple DEX units, general ART parity or Android rendering.
