"""Build/check owned v2-signed GLSL text asset controls. No shader or GPU execution."""

import argparse
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import tempfile
import zipfile


ROOT = Path(__file__).resolve().parent
SIG = runpy.run_path(str(ROOT.parent / "signed_splits" / "build_fixture.py"))
run, require, sha, signed_shape = (SIG[k] for k in ("run", "require", "sha", "check_v2_block"))
manifest = runpy.run_path(str(ROOT.parent / "split" / "build_fixture.py"))["manifest"]
PACKAGE, VERSION, FEATURE = "com.example.shadersplit", 42, "feature_shader"
manifest.__globals__["PACKAGE"] = PACKAGE
NAMES = ("base.apk", "feature-A.apk", "feature-B.apk")
VERTEX = "assets/vertex.glsl"
FRAGMENT = "assets/fragment.glsl"
PINNED = {
    "vertex.glsl": "53f02eb6c4ef5a3485c01a10eaf4fc8861d49add42e98733074ca6a0edd3f495",
    "fragment-a.glsl": "95a25e39b6ff630dbcfa43cf789bd765ce8d17d17b43e3d11004162914a2664c",
    "fragment-b.glsl": "e41f2ee4ddd4545d0e35aa0b2b60d48dfaf467e849c44831b8ad47e7223fa3dc",
}


def source(name):
    data = (ROOT / "src" / name).read_bytes()
    require(data.startswith(b"#version 300 es\n") and sha(data) == PINNED[name], "shader text pin changed")
    require(data.isascii() and b"\0" not in data, "not plain GLSL text")
    return data


def cpu_oracle(fragment):
    match = re.search(rb"^    pixel = vec4\(([01])\.0, ([01])\.0, ([01])\.0, ([01])\.0\);$", fragment, re.M)
    require(match, "expected a pinned constant fragment color")
    pixel = bytes(int(channel) * 255 for channel in match.groups())
    require(pixel[3] == 255, "constant output must be opaque")
    return {"surface": [32, 32], "format": "RGBA8", "uniform_pixel": list(pixel), "pixel_count": 1024,
            "cpu_expected_readback_sha256": sha(pixel * 1024)}


def pack(path, entries):
    with zipfile.ZipFile(path, "w", allowZip64=False) as z:
        for name, raw, method in entries:
            info = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            info.create_system, info.external_attr = 3, 0o100644 << 16
            z.writestr(info, raw, compress_type=method, compresslevel=9)


def verify(oracle, path, entries):
    raw = path.read_bytes()
    signature = signed_shape(raw)
    ref = run([*oracle, "verify", path])
    match = re.fullmatch(r"v2-only rsa2048 cert_sha256=([0-9a-f]{64}) warnings=0", ref)
    require(match and match[1] == signature["signer_cert_der_sha256"], "apksig disagreed with signer data")
    with zipfile.ZipFile(path) as z:
        require(z.namelist() == [n for n, _, _ in entries] and z.testzip() is None and
                all(z.read(n) == payload and z.getinfo(n).compress_type == method for n, payload, method in entries)
                and not path.with_suffix(path.suffix + ".idsig").exists(), "unexpected package payload")
    members = {name: {"sha256": sha(payload), "bytes": len(payload), "method": method}
               for name, payload, method in entries}
    pixels = None if len(entries) == 1 else cpu_oracle(entries[2][1])
    return dict(signature, apk_sha256=sha(raw), bytes=len(raw), reference_apksig=ref,
                members=members, pixel_oracle=pixels)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--jdk", type=Path, required=True)
    ap.add_argument("--apksig", type=Path, required=True)
    ap.add_argument("--out", type=Path, default=ROOT)
    ap.add_argument("--verify-only", action="store_true")
    args = ap.parse_args()
    jar = args.apksig.resolve()
    require(sha(jar.read_bytes()) == SIG["JAR_SHA256"], "unexpected apksig pin")
    if not args.verify_only:
        require(not any((args.out / name).exists() for name in (*NAMES, "provenance.json")),
                "fixture output exists; choose a fresh directory")
        args.out.mkdir(parents=True, exist_ok=True)
    jdk = args.jdk.resolve() / "bin"
    java, javac, keytool = (shutil.which(t, path=str(jdk)) for t in ("java", "javac", "keytool"))
    require(java and javac and (keytool or args.verify_only), "JDK tools unavailable")
    vertex, a, b = [source(name) for name in PINNED]
    payloads = [
        [("AndroidManifest.xml", manifest(None, VERSION), zipfile.ZIP_STORED)],
        *[[ ("AndroidManifest.xml", manifest(FEATURE, VERSION), zipfile.ZIP_STORED),
            (VERTEX, vertex, zipfile.ZIP_STORED), (FRAGMENT, frag, zipfile.ZIP_DEFLATED)] for frag in (a, b)],
    ]
    with tempfile.TemporaryDirectory(prefix="owned-shader-splits-") as td:
        temp = Path(td)
        run([javac, "--release", "8", "-g:none", "-cp", jar, "-d", temp,
             ROOT.parent / "signed_splits/ApksigFixture.java"])
        oracle = [java, "-cp", f"{temp}{os.pathsep}{jar}", "ApksigFixture"]
        key = temp / "shader-split-fixture.p12"
        if not args.verify_only:
            run([keytool, "-genkeypair", "-keyalg", "RSA", "-keysize", "2048", "-sigalg", "SHA256withRSA",
                 "-storetype", "PKCS12", "-storepass", "fixture-only", "-keypass", "fixture-only",
                 "-dname", "CN=Owned APK Shader Split Fixture", "-validity", "365", "-alias", "fixture",
                 "-keystore", key, "-noprompt"])
        records = {}
        for name, entries in zip(NAMES, payloads):
            target = (args.out if args.verify_only else temp) / name
            if not args.verify_only:
                unsigned = temp / f"unsigned-{name}"
                pack(unsigned, entries)
                run([*oracle, "sign", key, unsigned, target])
            records[name] = verify(oracle, target, entries)
        require(len({r["signer_cert_der_sha256"] for r in records.values()}) == 1, "test signer mismatch")
        report = {"scope": "owned GLSL assets / CPU pixel oracle, no GPU execution or Android install",
                  "package": PACKAGE, "versionCode": VERSION, "feature_name": FEATURE,
                  "apksig": "8.3.2", "apksig_checked_api": [24, 27], "apksig_sha256": SIG["JAR_SHA256"],
                  "archives": records}
        if args.verify_only:
            existing = json.loads((args.out / "provenance.json").read_text(encoding="utf-8-sig"))
            require(report == existing, "reference APK/signature/pixel oracle changed")
        else:
            for name in NAMES:
                shutil.copyfile(temp / name, args.out / name)
            (args.out / "provenance.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
