"""Build owned javac/D8 APKs with one no-argument static integer method. No downloads."""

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
run, digest, manifest = (STD[name] for name in ("run", "digest", "manifest"))
PACKAGE = "com.example.glesfixture"
CLASS = "Lcom/example/glesfixture/Control;"
METHOD = f"{CLASS}->frameWord()I"
manifest.__globals__["PKG"] = PACKAGE
SOURCE = ROOT / "src/com/example/glesfixture/Control.java"
ORACLE = ROOT / "src/Oracle.java"
ROLES = ("baseline", "palette", "cut", "both", "invalid-for-bridge")


def require(condition, why):
    if not condition:
        raise RuntimeError(why)


def pack(path, dex):
    with zipfile.ZipFile(path, "w") as archive:
        for name, data in [("AndroidManifest.xml", manifest()), ("classes.dex", dex)]:
            info = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            info.create_system, info.external_attr = 3, 0o100644 << 16
            archive.writestr(info, data, compress_type=zipfile.ZIP_STORED)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--jdk", type=Path, required=True, help="already installed JDK directory")
    ap.add_argument("--d8", type=Path, required=True, help="official pinned D8 8.3.37 r8lib.jar")
    ap.add_argument("--out", type=Path, default=ROOT, help="directory for generated APKs")
    ap.add_argument("--compare", type=Path, help="require identity to APKs in this other directory")
    ap.add_argument("--runtime", type=Path, help="also verify Rust apk-dex output against the JVM")
    args = ap.parse_args()
    if args.compare:
        require(args.out.resolve() != args.compare.resolve(), "rebuild and reference directories must differ")
    args.out.mkdir(parents=True, exist_ok=True)
    javac = shutil.which("javac", path=str(args.jdk.resolve() / "bin"))
    java = shutil.which("java", path=str(args.jdk.resolve() / "bin"))
    require(java and javac, "JDK bin must contain both java and javac")
    require(digest(args.d8.read_bytes()) == STD["D8_SHA"], "unexpected D8 hash")
    d8 = [java, "-cp", args.d8.resolve(), "com.android.tools.r8.D8"]
    source = SOURCE.read_text(encoding="ascii")
    require(source.count("return 0;") == 1, "expected exactly one literal to vary")

    archives = {}
    with tempfile.TemporaryDirectory(prefix="gles-control-build-") as tmp:
        for word, role in enumerate(ROLES):
            work = Path(tmp) / str(word)
            classes, dexout = work / "classes", work / "dex"
            classes.mkdir(parents=True)
            dexout.mkdir()
            variant = work / "Control.java"
            variant.write_text(source.replace("return 0;", f"return {word};"), encoding="ascii")
            run([javac, "--release", "8", "-g:none", "-d", classes, variant, ORACLE])
            oracle = int(run([java, "-cp", classes, "Oracle"]))
            require(oracle == word, "JVM oracle disagreed with fixture word")
            app = classes / "com/example/glesfixture/Control.class"
            run([*d8, "--release", "--min-api", "21", "--output", dexout, app])
            dex = (dexout / "classes.dex").read_bytes()
            require(dex[:8] == b"dex\n035\0" and hashlib.sha1(dex[32:]).digest() == dex[12:32]
                    and struct.unpack_from("<I", dex, 8)[0] == zlib.adler32(dex[12:])
                    and struct.unpack_from("<I", dex, 96)[0] == 1, "unexpected D8 output")
            apk = args.out / f"frame-{word}.apk"
            pack(apk, dex)
            data = apk.read_bytes()
            if args.compare:
                require(data == (args.compare / apk.name).read_bytes(), f"rebuild mismatch: {apk.name}")
            with zipfile.ZipFile(apk) as z:
                require(z.namelist() == ["AndroidManifest.xml", "classes.dex"]
                        and z.testzip() is None and z.read("classes.dex") == dex,
                        "APK corrupted or changed D8 output")
            report = {"role": role, "jvm_word": oracle, "apk_sha256": digest(data),
                      "dex_sha256": digest(dex), "bytes": len(data)}
            if args.runtime:
                output = run([args.runtime.resolve(), "apk-dex", apk, CLASS, "frameWord"])
                fields = output.split()
                require(f"method={METHOD}" in fields and f"result={word}" in fields,
                        f"Rust CLI disagreed with JVM: {output}")
                report["rust_cli"] = output
            archives[apk.name] = report
    require(len({row["dex_sha256"] for row in archives.values()}) == len(ROLES),
            "all input words must have distinct DEX bytes")
    print(json.dumps({"package": PACKAGE, "method": METHOD, "javac": run([javac, "-version"]),
                      "d8": run([*d8, "--version"]), "d8_sha256": STD["D8_SHA"],
                      "archives": archives}, indent=2))


if __name__ == "__main__":
    main()
