"""Build/recheck the owned v2-signed Button launcher fixture; no SDK or app install."""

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
DEX = runpy.run_path(str(ROOT / "build_dex.py"))
manifest = runpy.run_path(str(ROOT.parent / "signed_ui_jni" / "build_fixture.py"))["manifest"]
manifest.__globals__["PACKAGE"] = "com.example.clickfixture"
run, require, sha, signed_shape = (SIG[k] for k in ("run", "require", "sha", "check_v2_block"))
NAME = "signed-click.apk"
MEMBERS = ["AndroidManifest.xml", "classes.dex"]


def pack(path, expected):
    with zipfile.ZipFile(path, "w", allowZip64=False) as z:
        for name, raw in zip(MEMBERS, expected):
            item = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            item.create_system, item.external_attr = 3, 0o100644 << 16
            z.writestr(item, raw, compress_type=zipfile.ZIP_STORED)


def verify(oracle, path, expected):
    raw = path.read_bytes()
    signature = signed_shape(raw)
    result = run([*oracle, "verify", path])
    match = re.fullmatch(r"v2-only rsa2048 cert_sha256=([0-9a-f]{64}) warnings=0", result)
    require(match and match[1] == signature["signer_cert_der_sha256"], "apksig signer mismatch")
    with zipfile.ZipFile(path) as z:
        require(z.namelist() == MEMBERS and z.testzip() is None and
                all(i.compress_type == zipfile.ZIP_STORED for i in z.infolist()) and
                tuple(z.read(name) for name in MEMBERS) == expected and
                not path.with_suffix(path.suffix + ".idsig").exists(), "signed package payload changed")
    return dict(signature, apk_sha256=sha(raw), bytes=len(raw), reference_apksig=result,
                payload_sha256=dict(zip(MEMBERS, map(sha, expected))))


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
        require(not any((a.out / name).exists() for name in (NAME, "provenance.json")),
                "fixture output exists; choose a new directory")
        a.out.mkdir(parents=True, exist_ok=True)
    jdk = a.jdk.resolve() / "bin"
    java, javac, keytool = (shutil.which(t, path=str(jdk)) for t in ("java", "javac", "keytool"))
    require(java and javac and (keytool or a.verify_only), "JDK tools unavailable")
    standalone = a.out / "classes.dex"
    with tempfile.TemporaryDirectory(prefix="owned-signed-click-") as td:
        temp = Path(td)
        run([javac, "--release", "8", "-g:none", "-cp", jar, "-d", temp,
             ROOT.parent / "signed_splits/ApksigFixture.java"])
        oracle = [java, "-cp", f"{temp}{os.pathsep}{jar}", "ApksigFixture"]
        key = temp / "click-fixture.p12"
        if a.verify_only and a.d8 is None:
            dex = standalone.read_bytes()
            DEX["check_dex"](dex)
            jvm_events = DEX["EVENT_ORACLE"]
        else:
            dex, jvm_events = DEX["compile_click"](javac, java, a.d8, temp / "java-d8")
            if standalone.exists():
                require(dex == standalone.read_bytes(), "javac/D8 rebuild changed the standalone DEX")
        payload = (manifest(), dex)
        target = (a.out if a.verify_only else temp) / NAME
        if not a.verify_only:
            run([keytool, "-genkeypair", "-keyalg", "RSA", "-keysize", "2048", "-sigalg", "SHA256withRSA",
                 "-storetype", "PKCS12", "-storepass", "fixture-only", "-keypass", "fixture-only",
                 "-dname", "CN=Owned APK Button Click Fixture", "-validity", "365", "-alias", "fixture",
                 "-keystore", key, "-noprompt"])
            unsigned = temp / "unsigned-click.apk"
            pack(unsigned, payload)
            run([*oracle, "sign", key, unsigned, target])
        record = verify(oracle, target, payload)
        report = {"scope": "owned Button lifecycle/click fixture, no Android device installation",
                  "package": "com.example.clickfixture", "versionCode": 42, "apksig": "8.3.2",
                  "apksig_checked_api": [24, 27], "d8_sha256": DEX["STD"]["D8_SHA"],
                  "apksig_sha256": SIG["JAR_SHA256"], "jvm_event_oracle": jvm_events,
                  "archives": {NAME: record}}
        if a.verify_only:
            existing = json.loads((a.out / "provenance.json").read_text(encoding="utf-8-sig"))
            require(report == existing, "reference APK/signature payload changed")
        else:
            shutil.copyfile(target, a.out / NAME)
            if not standalone.exists():
                standalone.write_bytes(dex)
            (a.out / "provenance.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
