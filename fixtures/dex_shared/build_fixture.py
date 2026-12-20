"""Build deterministic APK of genuine D8 branch/loop variants and check the Java oracle."""

import argparse
import hashlib
import json
from pathlib import Path
import runpy
import shutil
import struct
import tempfile
import zipfile
import zlib


ROOT = Path(__file__).resolve().parent
STD = runpy.run_path(str(ROOT.parent / "standard" / "build_fixture.py"))
SIG = runpy.run_path(str(ROOT.parent / "signed_splits" / "build_fixture.py"))
run, require, sha = (SIG[k] for k in ("run", "require", "sha"))
manifest = STD["manifest"]
PACKAGE = "com.example.dexshared"
CLASS = "Lcom/example/dexshared/Branches;"
APK = "decoder-variants.apk"
CASES = {"countUp": 42, "countDown": 42, "control": -17}
manifest.__globals__["PKG"] = PACKAGE


def check_dex(raw):
    require(raw[:8] == b"dex\n035\0" and hashlib.sha1(raw[32:]).digest() == raw[12:32]
            and struct.unpack_from("<I", raw, 8)[0] == zlib.adler32(raw[12:])
            and struct.unpack_from("<I", raw, 96)[0] == 1,
            "expected DEX035 output with the one owned class")


def pack(path, dex):
    with zipfile.ZipFile(path, "w", allowZip64=False) as archive:
        for name, data in [("AndroidManifest.xml", manifest()), ("classes.dex", dex)]:
            item = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            item.create_system, item.external_attr = 3, 0o100644 << 16
            archive.writestr(item, data, compress_type=zipfile.ZIP_STORED)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--jdk", type=Path, required=True)
    ap.add_argument("--d8", type=Path, required=True)
    ap.add_argument("--out", type=Path, default=ROOT)
    ap.add_argument("--compare", type=Path, help="check exact output identity to separate prior fixture directory")
    args = ap.parse_args()
    if args.compare:
        require(args.out.resolve() != args.compare.resolve(), "rebuild and reference directories must differ")
    require(not any((args.out / name).exists() for name in (APK, "classes.dex", "provenance.json")),
            "fixture directory already contains a build; use a fresh --out")
    args.out.mkdir(parents=True, exist_ok=True)
    jdk = args.jdk.resolve() / "bin"
    java, javac = (shutil.which(t, path=str(jdk)) for t in ("java", "javac"))
    require(java and javac, "JDK tools unavailable")
    d8 = args.d8.resolve()
    require(sha(d8.read_bytes()) == STD["D8_SHA"], "unexpected D8 pin")
    with tempfile.TemporaryDirectory(prefix="owned-dex-variants-") as td:
        temp = Path(td)
        classes, dexout = temp / "classes", temp / "dex"
        classes.mkdir()
        dexout.mkdir()
        run([javac, "--release", "8", "-g:none", "-d", classes, ROOT / "Branches.java", ROOT / "Oracle.java"])
        observed = [int(x) for x in run([java, "-cp", classes, "Oracle"]).splitlines()]
        require(observed == list(CASES.values()), "independent JVM did not match fixture expectations")
        d8_tool = [java, "-cp", d8, "com.android.tools.r8.D8"]
        run([*d8_tool, "--release", "--min-api", "21", "--output", dexout,
             classes / "com/example/dexshared/Branches.class"])
        dex = (dexout / "classes.dex").read_bytes()
        check_dex(dex)
        apk = temp / APK
        pack(apk, dex)
        data = apk.read_bytes()
        if args.compare:
            require(dex == (args.compare / "classes.dex").read_bytes() and data == (args.compare / APK).read_bytes(),
                    "fresh javac/D8/APK output not byte-identical to reference")
        with zipfile.ZipFile(apk) as archive:
            require(archive.namelist() == ["AndroidManifest.xml", "classes.dex"] and archive.testzip() is None
                    and archive.read("classes.dex") == dex, "APK did not preserve original D8 output")
        report = {"scope": "owned unsigned static integer DEX branch/loop fixture",
                  "package": PACKAGE, "class": CLASS, "javac": run([javac, "-version"]),
                  "d8": run([*d8_tool, "--version"]), "d8_sha256": STD["D8_SHA"],
                  "jvm_oracle": dict(zip(CASES, observed)), "dex_sha256": sha(dex), "apk_sha256": sha(data),
                  "apk_bytes": len(data)}
        (args.out / "classes.dex").write_bytes(dex)
        (args.out / APK).write_bytes(data)
        (args.out / "provenance.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
