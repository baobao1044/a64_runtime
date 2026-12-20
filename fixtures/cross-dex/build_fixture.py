"""Build owned Java -> D8 DEX pairs, including controls. No network or SDK installs."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import struct
import subprocess
import tempfile
import zipfile
import zlib

ROOT = Path(__file__).resolve().parent
STD = runpy.run_path(str(ROOT.parent / "standard" / "build_fixture.py"))
# Borrow only the binary-manifest writer. The supplied DEXes are plain D8 outputs.
manifest = STD["manifest"]
manifest.__globals__["PKG"] = "com.example.cross"
H = lambda data: hashlib.sha256(data).hexdigest()
DESC = "Lcom/example/cross/Entry;"


def run(args):
    p = subprocess.run([str(x) for x in args], stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, text=True)
    if p.returncode:
        raise RuntimeError(f"{args[0]} failed: {p.stdout}")
    return p.stdout.strip()


def check(condition, message):
    if not condition:
        raise ValueError(message)


def package(outpath, entries):
    with zipfile.ZipFile(outpath, "w") as out:
        for name, data in entries:
            info = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            out.writestr(info, data, compress_type=zipfile.ZIP_STORED)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--jdk", type=Path, required=True)
    p.add_argument("--d8", type=Path, required=True)
    p.add_argument("--out", type=Path, default=ROOT, help="output directory")
    p.add_argument("--compare", type=Path, help="require byte identity with these APKs")
    a = p.parse_args()
    a.out.mkdir(parents=True, exist_ok=True)
    javac = shutil.which("javac", path=str(a.jdk / "bin"))
    java = shutil.which("java", path=str(a.jdk / "bin"))
    check(javac and java, "JDK must provide java and javac")
    check(H(a.d8.read_bytes()) == STD["D8_SHA"], "unexpected D8 hash")
    compile_d8 = [java, "-cp", a.d8.resolve(), "com.android.tools.r8.D8"]
    primary, helpers, jvm = None, {}, {}
    with tempfile.TemporaryDirectory(prefix="cross-dex-build-") as temp:
        for answer in (42, 99):
            work = Path(temp) / str(answer)
            classes = work / "classes"
            classes.mkdir(parents=True)
            helper_src = work / "Helper.java"
            helper_src.write_text((ROOT / "src/Helper.java.in").read_text().replace(
                "@VALUE@", str(answer)), encoding="ascii")
            run([javac, "--release", "8", "-g:none", "-d", classes,
                 ROOT / "src/Entry.java", helper_src, ROOT / "src/Oracle.java"])
            jvm[answer] = int(run([java, "-cp", classes, "Oracle"]))
            check(jvm[answer] == answer, "JVM result mismatch")
            for name in ("Entry", "Helper"):
                dexout = work / name
                dexout.mkdir()
                cls = classes / f"com/example/cross/{name}.class"
                run([*compile_d8, "--release", "--min-api", "21", "--output", dexout, cls])
                dex = (dexout / "classes.dex").read_bytes()
                check(dex[:8] == b"dex\n035\0" and
                      hashlib.sha1(dex[32:]).digest() == dex[12:32] and
                      struct.unpack_from("<I", dex, 8)[0] == zlib.adler32(dex[12:]),
                      "bad D8 output")
                if name == "Entry":
                    check(primary is None or primary == dex, "Entry must not change")
                    primary = dex
                else:
                    helpers[answer] = dex

    check(helpers[42] != helpers[99], "Helper control did not change")
    packs = {}
    for filename, value, reverse in (("cross-42.apk", 42, False),
                                      ("cross-99.apk", 99, False),
                                      ("cross-reverse.apk", 42, True)):
        entries = [("AndroidManifest.xml", manifest()), ("classes.dex", primary),
                   ("classes2.dex", helpers[value])]
        out = a.out / filename
        package(out, list(reversed(entries)) if reverse else entries)
        if a.compare:
            check(out.read_bytes() == (a.compare / filename).read_bytes(), "rebuild mismatch")
        packs[filename] = {"sha256": H(out.read_bytes()), "bytes": out.stat().st_size,
                           "jvm_expected": value, "reverse_zip": reverse}
    print(json.dumps({"javac": run([javac, "-version"]), "d8": run([*compile_d8, "--version"]),
                      "d8_sha256": STD["D8_SHA"], "primary_sha256": H(primary),
                      "secondary_sha256": {n: H(x) for n, x in helpers.items()},
                      "jvm_oracles": jvm, "archives": packs}, indent=2))


if __name__ == "__main__":
    main()
