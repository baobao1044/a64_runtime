"""Package and sign the owned D8 launcher and the exact existing JNI ARM fixture payloads."""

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
NATIVE = runpy.run_path(str(ROOT.parent / "signed_jni_plt" / "build_fixture.py"))
DEX = runpy.run_path(str(ROOT / "build_dex.py"))
run, require, sha, signed_shape = (SIG[k] for k in ("run", "require", "sha", "check_v2_block"))
FILES = NATIVE["FILES"]
PACKAGE, VERSION = NATIVE["PACKAGE"], 42
NAMES = ("ui-jni-42.apk", "ui-jni-99.apk")


def manifest():
    no = 0xffffffff
    uri = "http://schemas.android.com/apk/res/android"
    main, launcher = "android.intent.action.MAIN", "android.intent.category.LAUNCHER"
    names = ["name", "exported", "minSdkVersion", "targetSdkVersion", "versionCode", "android", uri,
             "manifest", "package", PACKAGE, "uses-sdk", "application", "activity", ".MainActivity",
             "intent-filter", "action", main, "category", launcher]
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

    sp = chunk(1, 28, p("5I", len(names), 0, 0x100, 28 + 4 * len(names), 0)
               + p(f"{len(names)}I", *offsets) + strings)
    ids = chunk(0x180, 8, p("5I", 0x01010003, 0x01010010, 0x0101020c, 0x01010270, 0x0101021b))
    ns = p("II", index("android"), index(uri))
    body = b"".join([sp, ids, node(0x100, 1, ns),
        start(1, "manifest", attr(None, "package", PACKAGE, 3), attr(uri, "versionCode", VERSION, 0x10)),
        start(2, "uses-sdk", attr(uri, "minSdkVersion", 24, 0x10), attr(uri, "targetSdkVersion", 28, 0x10)),
        end(2, "uses-sdk"), start(3, "application"),
        start(4, "activity", attr(uri, "name", ".MainActivity", 3), attr(uri, "exported", no, 0x12)),
        start(5, "intent-filter"), start(6, "action", attr(uri, "name", main, 3)), end(6, "action"),
        start(7, "category", attr(uri, "name", launcher, 3)), end(7, "category"),
        end(8, "intent-filter"), end(9, "activity"), end(10, "application"), end(11, "manifest"), node(0x101, 11, ns)])
    return chunk(3, 8, body)


def verify(oracle, path, expected):
    raw = path.read_bytes()
    signature = signed_shape(raw)
    result = run([*oracle, "verify", path])
    match = re.fullmatch(r"v2-only rsa2048 cert_sha256=([0-9a-f]{64}) warnings=0", result)
    require(match and match[1] == signature["signer_cert_der_sha256"], "apksig signer mismatch")
    with zipfile.ZipFile(path) as apk:
        require(apk.namelist() == FILES and apk.testzip() is None and
                all(i.compress_type == zipfile.ZIP_STORED for i in apk.infolist()), "unexpected APK ZIP membership")
        contents = tuple(apk.read(name) for name in FILES)
    require(contents == expected and not path.with_suffix(path.suffix + ".idsig").exists(),
            "signed package payload changed")
    return dict(signature, apk_sha256=sha(raw), bytes=len(raw), reference_apksig=result,
                payload_sha256=dict(zip(FILES, map(sha, contents))))


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--jdk", type=Path, required=True)
    ap.add_argument("--apksig", type=Path, required=True)
    ap.add_argument("--d8", type=Path, help="pinned D8 JAR; optional in verify-only mode")
    ap.add_argument("--out", type=Path, default=ROOT)
    ap.add_argument("--verify-only", action="store_true")
    a = ap.parse_args()
    jar = a.apksig.resolve()
    require(sha(jar.read_bytes()) == SIG["JAR_SHA256"], "unexpected apksig pin")
    if not a.verify_only:
        require(a.d8, "building requires the pinned D8 JAR")
        require(not any((a.out / name).exists() for name in (*NAMES, "provenance.json")),
                "fixture output exists; choose a new directory")
        a.out.mkdir(parents=True, exist_ok=True)
    jdk = a.jdk.resolve() / "bin"
    java, javac, keytool = (shutil.which(t, path=str(jdk)) for t in ("java", "javac", "keytool"))
    require(java and javac and (keytool or a.verify_only), "JDK tools unavailable")
    consumer = (ROOT.parent / "signed_jni_plt/libconsumer.so").read_bytes()
    pinned = json.loads((ROOT.parent / "signed_jni_plt/provenance.json").read_text(encoding="utf-8-sig"))
    require(sha(consumer) == pinned["archives"]["jni-plt-42.apk"]["payload_sha256"][FILES[2]],
            "standalone JNI consumer is not the known fixture")
    standalone = a.out / "classes.dex"
    with tempfile.TemporaryDirectory(prefix="owned-signed-ui-jni-") as td:
        temp = Path(td)
        run([javac, "--release", "8", "-g:none", "-cp", jar, "-d", temp,
             ROOT.parent / "signed_splits/ApksigFixture.java"])
        oracle = [java, "-cp", f"{temp}{os.pathsep}{jar}", "ApksigFixture"]
        key = temp / "ui-jni-fixture.p12"
        if a.verify_only and a.d8 is None:
            dex = standalone.read_bytes()
            DEX["check_dex"](dex)
        else:
            dex = DEX["compile_pair"](javac, java, a.d8, temp / "java-d8")
            if standalone.exists():
                require(dex == standalone.read_bytes(), "independent javac/D8 compile changed standalone bytes")
        if not a.verify_only:
            run([keytool, "-genkeypair", "-keyalg", "RSA", "-keysize", "2048", "-sigalg", "SHA256withRSA",
                 "-storetype", "PKCS12", "-storepass", "fixture-only", "-keypass", "fixture-only",
                 "-dname", "CN=Owned Signed UI JNI Fixture", "-validity", "365", "-alias", "fixture",
                 "-keystore", key, "-noprompt"])
        records = {}
        for name, value in zip(NAMES, (42, 99)):
            path = (a.out if a.verify_only else temp) / name
            payload = (manifest(), dex, consumer, NATIVE["owned_elf"](f"libprovider{value}.so").read_bytes())
            if not a.verify_only:
                unsigned = temp / f"unsigned-{name}"
                NATIVE["pack"](unsigned, payload)
                run([*oracle, "sign", key, unsigned, path])
            records[name] = dict(verify(oracle, path, payload), expected_preview=str(value))
        require(len({r["signer_cert_der_sha256"] for r in records.values()}) == 1, "test signer mismatch")
        report = {"scope": "owned UI preview fixtures, no Android installation or services",
                  "package": PACKAGE, "versionCode": VERSION, "apksig": "8.3.2", "apksig_checked_api": [24, 27],
                  "d8_sha256": DEX["STD"]["D8_SHA"], "apksig_sha256": SIG["JAR_SHA256"], "archives": records}
        if a.verify_only:
            existing = json.loads((a.out / "provenance.json").read_text(encoding="utf-8-sig"))
            require(report == existing, "reference APK/signature payload changed")
        else:
            for name in NAMES:
                shutil.copyfile(temp / name, a.out / name)
            if not standalone.exists():
                standalone.write_bytes(dex)
            (a.out / "provenance.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
