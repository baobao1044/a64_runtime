"""Sign/verify a controlled D8 caller and feature provider using the pinned Google apksig."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import tempfile
import zipfile


ROOT = Path(__file__).resolve().parent
CROSS = ROOT.parent / "cross-dex"
PRIOR = ROOT.parent / "signed_splits"
SIG = runpy.run_path(str(PRIOR / "build_fixture.py"))
run, require, sha, signed_shape = (SIG[k] for k in ("run", "require", "sha", "check_v2_block"))
manifest = runpy.run_path(str(ROOT.parent / "split" / "build_fixture.py"))["manifest"]
PACKAGE, VERSION, FEATURE = "com.example.cross", 42, "feature_extra"
manifest.__globals__["PACKAGE"] = PACKAGE
CONTENTS = ["AndroidManifest.xml", "classes.dex"]
NAMES = ("base.apk", "feature-42.apk", "feature-99.apk")


def source_dex():
    ref = json.loads((CROSS / "provenance.json").read_text(encoding="utf-8-sig"))
    base = None
    features = []
    for expected in (42, 99):
        name = f"cross-{expected}.apk"
        path = CROSS / name
        require(ref["jvm_oracles"][str(expected)] == expected and
                ref["archives"][name]["sha256"] == sha(path.read_bytes()), "D8 source APK is not pinned")
        with zipfile.ZipFile(path) as apk:
            require(apk.namelist() == [*CONTENTS, "classes2.dex"] and apk.testzip() is None,
                    "unexpected archive content in D8 source")
            entry, helper = apk.read("classes.dex"), apk.read("classes2.dex")
        require(entry[:8] == helper[:8] == b"dex\n035\0" and
                sha(entry) == ref["primary_sha256"] and
                sha(helper) == ref["secondary_sha256"][str(expected)], "wrong D8 source hashes")
        require(base is None or entry == base, "caller must remain constant")
        base = entry
        features.append(helper)
    require(features[0] != features[1], "both provider bytecode streams are identical")
    return (base, *features)


def pack(path, split, dex):
    with zipfile.ZipFile(path, "w", allowZip64=False) as apk:
        for name, raw in zip(CONTENTS, (manifest(split, VERSION), dex)):
            member = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            member.create_system, member.external_attr = 3, 0o100644 << 16
            apk.writestr(member, raw, compress_type=zipfile.ZIP_STORED)


def inspect(oracle, path, split, dex):
    raw = path.read_bytes()
    signature = signed_shape(raw)
    verified = run([*oracle, "verify", path])
    expected = re.fullmatch(r"v2-only rsa2048 cert_sha256=([0-9a-f]{64}) warnings=0", verified)
    require(expected and expected[1] == signature["signer_cert_der_sha256"], "reference signer mismatch")
    require(not path.with_suffix(path.suffix + ".idsig").exists(), "unexpected v4 sidecar")
    axml = manifest(split, VERSION)
    with zipfile.ZipFile(path) as apk:
        require(apk.namelist() == CONTENTS and apk.testzip() is None and
                apk.read("AndroidManifest.xml") == axml and apk.read("classes.dex") == dex,
                "package does not contain the unchanged intended manifest/D8 payload")
    return dict(signature, apk_sha256=sha(raw), bytes=len(raw), manifest_sha256=sha(axml),
                dex_sha256=sha(dex), declared_split=split, reference_apksig=verified)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--jdk", type=Path, required=True)
    ap.add_argument("--apksig", type=Path, required=True)
    ap.add_argument("--out", type=Path, default=ROOT)
    ap.add_argument("--verify-only", action="store_true")
    args = ap.parse_args()
    jar = args.apksig.resolve()
    data = jar.read_bytes()
    require(sha(data) == SIG["JAR_SHA256"] and hashlib.sha1(data).hexdigest() == SIG["JAR_SHA1"],
            "unexpected apksig pin")
    jdk = args.jdk.resolve() / "bin"
    java, javac, keytool = (shutil.which(tool, path=str(jdk)) for tool in ("java", "javac", "keytool"))
    require(java and javac and (keytool or args.verify_only), "JDK tools unavailable")
    if not args.verify_only:
        require(not any((args.out / name).exists() for name in (*NAMES, "provenance.json")),
                "fixture output exists; choose a new directory")
        args.out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="owned-feature-signer-") as td:
        tmp = Path(td)
        run([javac, "--release", "8", "-g:none", "-cp", jar, "-d", tmp, PRIOR / "ApksigFixture.java"])
        oracle = [java, "-cp", f"{tmp}{os.pathsep}{jar}", "ApksigFixture"]
        deliver = tmp if not args.verify_only else args.out
        mock_key = tmp / "feature-fixture.p12"
        if not args.verify_only:
            run([keytool, "-genkeypair", "-keyalg", "RSA", "-keysize", "2048", "-sigalg", "SHA256withRSA",
                 "-storetype", "PKCS12", "-storepass", "fixture-only", "-keypass", "fixture-only",
                 "-dname", "CN=Owned Code Split Fixture", "-validity", "365",
                 "-alias", "fixture", "-keystore", mock_key, "-noprompt"])
        records = {}
        for name, split, dex in zip(NAMES, (None, FEATURE, FEATURE), source_dex()):
            target = deliver / name
            if not args.verify_only:
                unsigned = tmp / f"unsigned-{name}"
                pack(unsigned, split, dex)
                run([*oracle, "sign", mock_key, unsigned, target])
            records[name] = inspect(oracle, target, split, dex)
        require(len({v["signer_cert_der_sha256"] for v in records.values()}) == 1,
                "packages must have the same verified certificate")
        left, right = records[NAMES[1]], records[NAMES[2]]
        require(left["manifest_sha256"] == right["manifest_sha256"] and left["dex_sha256"] != right["dex_sha256"],
                "control must change only the provider payload")
        report = {"scope": "owned synthetic signed code split fixtures, no Android install or guest GLES",
                  "package": PACKAGE, "versionCode": VERSION, "apksig": "8.3.2",
                  "apksig_official_sha256": SIG["JAR_SHA256"], "apksig_checked_platform_versions": [24, 27],
                  "static_expected_sets": [[NAMES[0], NAMES[1], 42], [NAMES[0], NAMES[2], 99]],
                  "archives": records}
        if args.verify_only:
            prior = json.loads((args.out / "provenance.json").read_text(encoding="utf-8-sig"))
            require(prior == report, "reference APK/signature/provenance changed")
        else:
            for name in NAMES:
                shutil.copyfile(tmp / name, args.out / name)
            (args.out / "provenance.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
