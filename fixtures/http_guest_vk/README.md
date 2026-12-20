# Owned Android DEX HTTP smoke fixture

This is a plain synthetic fixture for the emulator's narrow private-loopback test. It is not Chrome, WebView, an Android networking implementation, a server, or an Android install. `HttpProbe.java` has no launcher or dependency on Play Services.

## Artifact identity and reproduction

- Both APKs contain the same exact javac/D8 `classes.dex` and an owned v2 signature from the same ephemeral test certificate.
- `http-permitted.apk` has one direct Android `uses-permission` INTERNET child. `http-no-permission.apk` has none. Both intentionally retain the permission spelling in the binary string pool. Detect permission by decoding the manifest, not a string search.
- `provenance.json` records the APK hashes, signing certificate DER hash, payload hashes and the independent official apksig results. No JAR, private key or credentials are included.
- `dex-proof.json` records the exact DEX method IDs, frame, instruction words and the two detached array payloads. It is a static byte-level inspection, not an execution trace.

From this directory, use an existing JDK and locally available pinned D8 8.3.37 and apksig 8.3.2:

```powershell
python -B .\build_fixture.py --jdk '<jdk home>' --d8 '<r8lib.jar>' --apksig '<apksig-8.3.2.jar>' --verify-only
python -B .\report_dex.py
```

Omit `--verify-only` and set `--out` to a fresh directory to regenerate; the ephemeral signing certificate and APK hashes will change. Neither command runs the probe's Java or DEX methods.

## Wire and guest oracle

1. The owned `Lcom/example/httpfixture/HttpProbe;->exchange()I` method requests a logical `Socket("127.0.0.1", 4242)`. The runtime should bind a fresh private IPv4 loopback pair. It must not connect to host port 4242, an existing local service, a caller-provided address, or any off-host destination.
2. Exact 40 request bytes: `GET /probe HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n`. The DEX creates the byte array, passes it to `OutputStream.write([B)V` and half-closes its send direction with `Socket.shutdownOutput()V`. Require the owned peer to observe 40 bytes and EOF.
3. The peer sends exact 38-byte headers `HTTP/1.0 200 OK\r\nContent-Length: 1\r\n\r\n`, followed by one raw byte `0x2a` (42) or `0x63` (99), then EOF. Marker bytes are not a decimal text string. DEX reads and compares the full header from its own embedded byte array, reads the next byte, checks for EOF, closes and returns the raw marker. The peer is varied; the APK stays identical.
4. The positive path should execute exactly 294 DEX instructions: 17 setup + 38 iterations of 7 + a terminating loop condition + 10 cleanup/result instructions. Array data and its alignment word do not execute. The same positive APK under 293 instructions must fail before a connection is opened. Independently deny permission missing, local grant missing, untrusted artifact, or mismatched DEX prior to binding. Malformed header or extra body data must not yield a success marker. A later runtime may report transport failure if a frame is incomplete or stalled; bound the read/write window.

A host-side HTTP proof in `../chrome_local` is separate. It does not imply that this guest method ran, and successful execution here does not imply the browser runs.