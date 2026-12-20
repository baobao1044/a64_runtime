"""Rebuild two owned javac/D8 launcher APKs. No downloads, installs or Android image."""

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
PACKAGE = "com.example.d8launcher"
CLS = Path("com/example/d8launcher/MainActivity.class")
SOURCE = ROOT / "src/com/example/d8launcher/MainActivity.java"
ORACLE = ROOT / "src/Oracle.java"
TESTS = (("d8-launcher.apk", "Hello from D8"),
         ("d8-launcher-control.apk", "D8 control text differs"))
STD = runpy.run_path(str(ROOT.parent / "standard" / "build_fixture.py"))
manifest = runpy.run_path(str(ROOT.parent / "launcher" / "build_fixture.py"))["manifest"]
manifest.__globals__["PKG"] = PACKAGE


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def run(args):
    p = subprocess.run([str(a) for a in args], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       text=True)
    require(p.returncode == 0, f"{args[0]} exited {p.returncode}: {p.stdout}")
    return p.stdout.strip()


def pack(path, entries):
    with zipfile.ZipFile(path, "w") as archive:
        for name, raw in entries:
            item = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            item.create_system = 3
            item.external_attr = 0o100644 << 16
            archive.writestr(item, raw, compress_type=zipfile.ZIP_STORED)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--jdk", type=Path, required=True, help="already installed JDK directory")
    ap.add_argument("--d8", type=Path, required=True, help="official pinned D8 8.3.37 r8lib.jar")
    ap.add_argument("--out", type=Path, default=ROOT)
    ap.add_argument("--compare", type=Path, help="require byte-for-byte match with APKs here")
    args = ap.parse_args()
    if args.compare:
        require(args.out.resolve() != args.compare.resolve(), "rebuild and reference directories must differ")
    args.out.mkdir(parents=True, exist_ok=True)
    javac = shutil.which("javac", path=str(args.jdk.resolve() / "bin"))
    java = shutil.which("java", path=str(args.jdk.resolve() / "bin"))
    require(javac and java, "JDK bin must contain java and javac")
    require(sha(args.d8.read_bytes()) == STD["D8_SHA"], "D8 jar SHA-256 mismatch")
    jvm = [java, "-cp", args.d8.resolve(), "com.android.tools.r8.D8"]
    compile_java = [javac, "--release", "8", "-g:none"]
    source = SOURCE.read_text(encoding="ascii")
    require(source.count('"Hello from D8"') == 1, "control requires exactly one string literal")
    results = {}
    with tempfile.TemporaryDirectory(prefix="d8-launcher-") as td:
        temp = Path(td)
        stub_sources = sorted((ROOT / "stubs").rglob("*.java"))
        stubs = temp / "stubs"
        stubs.mkdir()
        run([*compile_java, "-d", stubs, *stub_sources])
        lib = temp / "compile-only.jar"
        pack(lib, [(f.relative_to(stubs).as_posix(), f.read_bytes())
                   for f in sorted(stubs.rglob("*.class"))])
        for i, (filename, expected) in enumerate(TESTS):
            work = temp / str(i)
            classes, dexdir = work / "classes", work / "dex"
            classes.mkdir(parents=True)
            dexdir.mkdir()
            variant = work / "MainActivity.java"
            variant.write_text(source.replace('"Hello from D8"', f'"{expected}"'), encoding="ascii")
            run([*compile_java, "-classpath", stubs, "-d", classes, variant, ORACLE])
            result = run([java, "-cp", os.pathsep.join(map(str, [classes, stubs])), "Oracle", expected])
            require(result == expected, f"JVM oracle unexpectedly returned {result!r}")
            # Include only the app class. Neither stubs nor the Java oracle enter D8 as program input.
            app_class = classes / CLS
            run([*jvm, "--release", "--min-api", "21", "--lib", lib, "--output", dexdir,
                 app_class])
            require([p.name for p in dexdir.iterdir()] == ["classes.dex"], "unexpected D8 output")
            dex = (dexdir / "classes.dex").read_bytes()
            require(dex[:8] == b"dex\n035\0" and hashlib.sha1(dex[32:]).digest() == dex[12:32]
                    and struct.unpack_from("<I", dex, 8)[0] == zlib.adler32(dex[12:]),
                    "unexpected DEX header or checksum")
            require(struct.unpack_from("<I", dex, 96)[0] == 1, "expected exactly one class def")
            apk = args.out / filename
            pack(apk, [("AndroidManifest.xml", manifest()), ("classes.dex", dex)])
            artifact = apk.read_bytes()
            if args.compare:
                require(artifact == (args.compare / filename).read_bytes(), "APK rebuild mismatch")
            with zipfile.ZipFile(apk, "r") as z:
                require(z.namelist() == ["AndroidManifest.xml", "classes.dex"] and z.testzip() is None
                        and z.read("classes.dex") == dex, "APK modified D8 output")
            results[filename] = {"apk_sha256": sha(artifact), "dex_sha256": sha(dex),
                                 "class_sha256": sha(app_class.read_bytes()), "bytes": len(artifact),
                                 "jvm_oracle": result}
    print(json.dumps({"package": PACKAGE, "javac": run([javac, "-version"]),
                      "d8": run([*jvm, "--version"]), "d8_sha256": STD["D8_SHA"],
                      "d8_url": STD["URL"], "archives": results}, indent=2))


if __name__ == "__main__":
    main()
