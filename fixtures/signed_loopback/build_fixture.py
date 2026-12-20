"""Build or check two synthetic, signed network-code APKs; never execute their guest bytecode."""

import argparse
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import struct
import tempfile
import zipfile


ROOT = Path(__file__).resolve().parent
SIG = runpy.run_path(str(ROOT.parent / "signed_splits" / "build_fixture.py"))
DEX = runpy.run_path(str(ROOT / "build_dex.py"))
run, require, sha, signed_shape = (SIG[k] for k in ("run", "require", "sha", "check_v2_block"))
PACKAGE, VERSION = "com.example.netfixture", 42
CASES = (("loopback-permitted.apk", True), ("loopback-no-permission.apk", False))
INTERNET = "android.permission.INTERNET"
ZIP_NAMES = ["AndroidManifest.xml", "classes.dex"]


def manifest(permitted):
    no = 0xffffffff
    android = "http://schemas.android.com/apk/res/android"
    # Both pools deliberately contain the permission spelling. Only a direct
    # uses-permission element is evidence of a permission declaration.
    names = ["name", "versionCode", "minSdkVersion", "targetSdkVersion", "android", android,
             "manifest", "package", PACKAGE, "uses-sdk", "uses-permission", INTERNET, "application"]
    index, offsets, strings = names.index, [], bytearray()
    for name in names:
        utf8 = name.encode("ascii")
        require(len(utf8) < 128, "fixture AXML string out of range")
        offsets.append(len(strings))
        strings.extend(bytes([len(utf8)] * 2) + utf8 + b"\0")
    strings.extend(bytes(-len(strings) % 4))

    def p(fmt, *values):
        return struct.pack("<" + fmt, *values)

    def chunk(kind, hs, body):
        return p("HHI", kind, hs, 8 + len(body)) + body

    def node(kind, line, body):
        return chunk(kind, 16, p("II", line, no) + body)

    def start(line, name, *attrs):
        return node(0x102, line, p("II6H", no, index(name), 20, 20, len(attrs), 0, 0, 0) + b"".join(attrs))

    def end(line, name):
        return node(0x103, line, p("II", no, index(name)))

    def attr(ns, name, value, typ):
        raw = index(value) if typ == 3 else no
        return p("IIIHBBI", no if ns is None else index(ns), index(name), raw, 8, 0, typ,
                 raw if typ == 3 else value)

    pool = chunk(1, 28, p("5I", len(names), 0, 0x100, 28 + 4 * len(names), 0)
                 + p(f"{len(names)}I", *offsets) + strings)
    resource_ids = chunk(0x180, 8, p("4I", 0x01010003, 0x0101021b, 0x0101020c, 0x01010270))
    ns = p("II", index("android"), index(android))
    permission = (start(3, "uses-permission", attr(android, "name", INTERNET, 3)) + end(3, "uses-permission")) if permitted else b""
    body = b"".join([pool, resource_ids, node(0x100, 1, ns),
        start(1, "manifest", attr(None, "package", PACKAGE, 3), attr(android, "versionCode", VERSION, 0x10)),
        start(2, "uses-sdk", attr(android, "minSdkVersion", 24, 0x10), attr(android, "targetSdkVersion", 28, 0x10)),
        end(2, "uses-sdk"), permission, start(4, "application"), end(4, "application"),
        end(5, "manifest"), node(0x101, 5, ns)])
    return chunk(3, 8, body)


def pack(path, expected):
    with zipfile.ZipFile(path, "w", allowZip64=False) as z:
        for name, raw in zip(ZIP_NAMES, expected):
            info = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            info.create_system, info.external_attr = 3, 0o100644 << 16
            z.writestr(info, raw, compress_type=zipfile.ZIP_STORED)


def verify(oracle, path, expected):
    raw = path.read_bytes()
    signature = signed_shape(raw)
    ref = run([*oracle, "verify", path])
    match = re.fullmatch(r"v2-only rsa2048 cert_sha256=([0-9a-f]{64}) warnings=0", ref)
    require(match and match[1] == signature["signer_cert_der_sha256"], "apksig disagreed with signer data")
    with zipfile.ZipFile(path) as z:
        require(z.namelist() == ZIP_NAMES and z.testzip() is None and
                tuple(z.read(n) for n in ZIP_NAMES) == expected and
                not path.with_suffix(path.suffix + ".idsig").exists(), "unexpected package payload")
    return dict(signature, apk_sha256=sha(raw), bytes=len(raw), reference_apksig=ref,
                payload_sha256=dict(zip(ZIP_NAMES, map(sha, expected))))


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--jdk", type=Path, required=True)
    ap.add_argument("--apksig", type=Path, required=True)
    ap.add_argument("--d8", type=Path, help="pinned compiler JAR, optional in verify-only mode")
    ap.add_argument("--out", type=Path, default=ROOT)
    ap.add_argument("--verify-only", action="store_true")
    a = ap.parse_args()
    jar = a.apksig.resolve()
    require(sha(jar.read_bytes()) == SIG["JAR_SHA256"], "unexpected apksig pin")
    if not a.verify_only:
        require(a.d8, "building requires the pinned D8 JAR")
        require(not any((a.out / name).exists() for name in [*(n for n, _ in CASES), "provenance.json"]),
                "fixture output exists; choose a fresh directory")
        a.out.mkdir(parents=True, exist_ok=True)
    jdk = a.jdk.resolve() / "bin"
    java, javac, keytool = (shutil.which(t, path=str(jdk)) for t in ("java", "javac", "keytool"))
    require(java and javac and (keytool or a.verify_only), "JDK tools unavailable")
    standalone = a.out / "classes.dex"
    with tempfile.TemporaryDirectory(prefix="owned-signed-loopback-") as td:
        temp = Path(td)
        run([javac, "--release", "8", "-g:none", "-cp", jar, "-d", temp,
             ROOT.parent / "signed_splits/ApksigFixture.java"])
        oracle = [java, "-cp", f"{temp}{os.pathsep}{jar}", "ApksigFixture"]
        key = temp / "loopback-fixture.p12"
        if a.verify_only and not a.d8:
            dex = standalone.read_bytes()
            DEX["check_dex"](dex)
        else:
            dex = DEX["compile_probe"](javac, java, a.d8, temp / "source")
            if standalone.exists():
                require(dex == standalone.read_bytes(), "fresh javac/D8 bytes differ from standalone DEX")
        if not a.verify_only:
            run([keytool, "-genkeypair", "-keyalg", "RSA", "-keysize", "2048", "-sigalg", "SHA256withRSA",
                 "-storetype", "PKCS12", "-storepass", "fixture-only", "-keypass", "fixture-only",
                 "-dname", "CN=Owned APK Loopback Fixture", "-validity", "365", "-alias", "fixture",
                 "-keystore", key, "-noprompt"])
        records = {}
        for name, permitted in CASES:
            target = (a.out if a.verify_only else temp) / name
            expected = (manifest(permitted), dex)
            if not a.verify_only:
                unsigned = temp / f"unsigned-{name}"
                pack(unsigned, expected)
                run([*oracle, "sign", key, unsigned, target])
            records[name] = dict(verify(oracle, target, expected), declared_internet=permitted)
        require(len({r["signer_cert_der_sha256"] for r in records.values()}) == 1, "test signer mismatch")
        report = {"scope": "owned loopback DEX data fixtures, no JVM or real socket execution",
                  "package": PACKAGE, "versionCode": VERSION, "apksig": "8.3.2", "apksig_checked_api": [24, 27],
                  "d8_sha256": DEX["STD"]["D8_SHA"], "apksig_sha256": SIG["JAR_SHA256"], "archives": records}
        if a.verify_only:
            existing = json.loads((a.out / "provenance.json").read_text(encoding="utf-8-sig"))
            require(report == existing, "reference APK, signature or payload changed")
        else:
            for name, _ in CASES:
                shutil.copyfile(temp / name, a.out / name)
            if not standalone.exists():
                standalone.write_bytes(dex)
            (a.out / "provenance.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
