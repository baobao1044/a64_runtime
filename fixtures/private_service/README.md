# Owned private-service APK

One launcher, `com.example.privateservice.MainActivity`, and one explicitly
non-exported service, `com.example.privateservice.EchoService`, are declared
in a genuine AAPT2 binary manifest. The service requests the app-private
process suffix `:worker`; it has no intent filter. The manifest declares no
permissions. Neither component performs network or filesystem I/O.

`EchoService` is a genuine javac/D8 class extending `android.app.Service`.
Its public override `onBind(Landroid/content/Intent;)Landroid/os/IBinder;`
returns null. Its separate public static method
`Lcom/example/privateservice/EchoService;->mix(I)I` computes Java
`int` addition `request + 7` (including ordinary 32-bit wraparound).
This package therefore provides **no Binder endpoint, IPC routing, process
startup proof, or actual component execution**. The method is only a small
pure target for a possible later dispatch test.

| File | Evidence |
| --- | --- |
| `private-service.apk` | Reproducible unsigned APK, rebuilt twice and compared byte-for-byte |
| `private-service-v2.apk` | Same ZIP payloads, signed with a fixture-only ephemeral RSA-2048 key |
| `AndroidManifest.bin`, `dump-xmltree.txt` | Exact APK-root binary manifest and independent AAPT2 metadata dump from both archives |
| `classes-dex.txt` | DEX 035 code units, register counts and exact method descriptors |
| `provenance.json` | APK/payload/tool SHA-256 digests and Google apksig oracle |

Google apksig verifies the signed copy as v2-only on API 24–27 without warnings.
The private key and downloaded build tools are not included. No Android
installation, app launch, service/process launch, or emulator was used.

## Offline Windows reproduction

Use the same cached Temurin JDK 25.0.5, pinned Google D8 8.3.37 JAR, AAPT2
2.19-10880808, API 34 `android.jar`, and Google apksig 8.3.2 JAR as the
adjacent `resource_ui` fixture. The script does not fetch tools; it uses a
temporary build/key directory underneath an existing output directory.

```powershell
python -B fixtures/private_service/build_fixture.py --jdk 'C:\path\to\jdk' --d8 'C:\path\to\r8lib.jar' --aapt2 'C:\path\to\aapt2.exe' --android-jar 'C:\path\to\android.jar' --apksig 'C:\path\to\apksig-8.3.2.jar' --out 'C:\existing\clean-output' --compare fixtures/private_service
```

The `--compare` option verifies the checked-in unsigned APK byte for byte.
Re-signing intentionally changes the ephemeral certificate and signed APK
hash, not the payload. Zipped DEX is the original compiler output. D8 uses
min-api 21 for DEX 035; the manifest's minSdk remains 24.
