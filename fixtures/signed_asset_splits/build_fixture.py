"""Build or check signed raw UTF-8 split-asset controls with Google apksig, no Android SDK."""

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
PRIOR = ROOT.parent / "signed_splits"
SIG = runpy.run_path(str(PRIOR / "build_fixture.py"))
run, require, sha, signed_shape = (SIG[k] for k in ("run", "require", "sha", "check_v2_block"))
manifest = runpy.run_path(str(ROOT.parent / "split" / "build_fixture.py"))["manifest"]
PACKAGE, VERSION, FEATURE = "com.example.assetsplit", 42, "feature_assets"
manifest.__globals__["PACKAGE"] = PACKAGE
CASES = (
    ("base.apk", None, "assets/base.txt", b"Hello from verified base", zipfile.ZIP_STORED),
    ("feature-A.apk", FEATURE, "assets/hello.txt", b"Hello from verified split A", zipfile.ZIP_DEFLATED),
    ("feature-B.apk", FEATURE, "assets/hello.txt", b"Hello from verified split B", zipfile.ZIP_DEFLATED),
)


def pack(path, split, asset, data, method):
    with zipfile.ZipFile(path, "w", allowZip64=False) as apk:
        for name, raw, compression in [("AndroidManifest.xml", manifest(split, VERSION), zipfile.ZIP_STORED),
                                       (asset, data, method)]:
            member = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            member.create_system, member.external_attr = 3, 0o100644 << 16
            apk.writestr(member, raw, compress_type=compression, compresslevel=9)


def inspect(oracle, path, split, asset, data, method):
    raw = path.read_bytes()
    signature = signed_shape(raw)
    verified = run([*oracle, "verify", path])
    matched = re.fullmatch(r"v2-only rsa2048 cert_sha256=([0-9a-f]{64}) warnings=0", verified)
    require(matched and matched[1] == signature["signer_cert_der_sha256"], "apksig signer mismatch")
    require(not path.with_suffix(path.suffix + ".idsig").exists(), "unexpected v4 sidecar")
    axml = manifest(split, VERSION)
    with zipfile.ZipFile(path) as apk:
        require(apk.namelist() == ["AndroidManifest.xml", asset] and apk.testzip() is None and
                apk.getinfo(asset).compress_type == method and apk.read(asset) == data and
                apk.getinfo("AndroidManifest.xml").compress_type == zipfile.ZIP_STORED and
                apk.read("AndroidManifest.xml") == axml, "unexpected signed manifest/asset data or method")
    return dict(signature, apk_sha256=sha(raw), bytes=len(raw), manifest_sha256=sha(axml),
                declared_split=split, asset_path=asset, asset_utf8=data.decode("utf-8"),
                asset_sha256=sha(data), asset_zip_method=method, reference_apksig=verified)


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
        require(not any((args.out / name).exists() for name in [*(c[0] for c in CASES), "provenance.json"]),
                "fixture output exists; choose a new directory")
        args.out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="owned-asset-signer-") as td:
        tmp = Path(td)
        run([javac, "--release", "8", "-g:none", "-cp", jar, "-d", tmp, PRIOR / "ApksigFixture.java"])
        oracle = [java, "-cp", f"{tmp}{os.pathsep}{jar}", "ApksigFixture"]
        deliver = args.out if args.verify_only else tmp
        test_key = tmp / "asset-fixture.p12"
        if not args.verify_only:
            run([keytool, "-genkeypair", "-keyalg", "RSA", "-keysize", "2048", "-sigalg", "SHA256withRSA",
                 "-storetype", "PKCS12", "-storepass", "fixture-only", "-keypass", "fixture-only",
                 "-dname", "CN=Owned APK Asset Split Fixture", "-validity", "365",
                 "-alias", "fixture", "-keystore", test_key, "-noprompt"])
        records = {}
        for name, *case in CASES:
            target = deliver / name
            if not args.verify_only:
                unsigned = tmp / f"unsigned-{name}"
                pack(unsigned, *case)
                run([*oracle, "sign", test_key, unsigned, target])
            records[name] = inspect(oracle, target, *case)
        require(len({v["signer_cert_der_sha256"] for v in records.values()}) == 1,
                "packages must have the same verified certificate")
        first, other = records["feature-A.apk"], records["feature-B.apk"]
        require(first["manifest_sha256"] == other["manifest_sha256"] and
                first["asset_sha256"] != other["asset_sha256"] and
                first["asset_zip_method"] == other["asset_zip_method"],
                "control must change only the raw asset")
        report = {"scope": "owned raw assets only; no resources.arsc, DEX or Android install",
                  "package": PACKAGE, "versionCode": VERSION, "apksig": "8.3.2",
                  "apksig_official_sha256": SIG["JAR_SHA256"], "apksig_checked_platform_versions": [24, 27],
                  "archives": records}
        if args.verify_only:
            prior = json.loads((args.out / "provenance.json").read_text(encoding="utf-8-sig"))
            require(prior == report, "reference APK/signature/provenance changed")
        else:
            for name, *_ in CASES:
                shutil.copyfile(tmp / name, args.out / name)
            (args.out / "provenance.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
