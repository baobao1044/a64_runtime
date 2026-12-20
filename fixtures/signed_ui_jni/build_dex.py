"""Compile the owned MainActivity/Smoke pair to unmodified D8 DEX 035."""

import argparse
import hashlib
from pathlib import Path
import runpy
import shutil
import struct
import tempfile
import zipfile
import zlib


ROOT = Path(__file__).resolve().parent
STUBS = ROOT.parent / "d8_launcher" / "stubs"
STD = runpy.run_path(str(ROOT.parent / "standard" / "build_fixture.py"))
SIG = runpy.run_path(str(ROOT.parent / "signed_splits" / "build_fixture.py"))
run, sha, require = (SIG[k] for k in ("run", "sha", "require"))


def check_dex(dex):
    require(dex[:8] == b"dex\n035\0" and hashlib.sha1(dex[32:]).digest() == dex[12:32]
            and struct.unpack_from("<I", dex, 8)[0] == zlib.adler32(dex[12:])
            and struct.unpack_from("<I", dex, 96)[0] == 2,
            "expected D8 DEX035 with exactly MainActivity and Smoke")


def compile_pair(javac, java, d8, temp):
    d8 = d8.resolve()
    require(sha(d8.read_bytes()) == STD["D8_SHA"], "unexpected D8 pin")
    temp.mkdir(parents=True)
    stubs, classes, dexout = (temp / name for name in ("stubs", "classes", "dex"))
    for path in (stubs, classes, dexout):
        path.mkdir()
    cmd = [javac, "--release", "8", "-g:none"]
    run([*cmd, "-d", stubs, *sorted(STUBS.rglob("*.java"))])
    run([*cmd, "-classpath", stubs, "-d", classes, ROOT / "MainActivity.java", ROOT / "Smoke.java"])
    lib = temp / "compile-only.jar"
    with zipfile.ZipFile(lib, "w") as archive:
        for stub in sorted(stubs.rglob("*.class")):
            archive.write(stub, stub.relative_to(stubs).as_posix())
    pkg = classes / "com/example/nativefixture"
    run([java, "-cp", d8, "com.android.tools.r8.D8", "--release", "--min-api", "21", "--lib", lib,
         "--output", dexout, pkg / "MainActivity.class", pkg / "Smoke.class"])
    raw = (dexout / "classes.dex").read_bytes()
    check_dex(raw)
    return raw


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--jdk", type=Path, required=True)
    ap.add_argument("--d8", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args()
    java, javac = (shutil.which(t, path=str(a.jdk.resolve() / "bin")) for t in ("java", "javac"))
    require(java and javac, "JDK tools unavailable")
    with tempfile.TemporaryDirectory(prefix="owned-ui-jni-d8-") as td:
        data = compile_pair(javac, java, a.d8, Path(td) / "work")
        if a.out.exists():
            require(a.out.read_bytes() == data, "refusing to overwrite different DEX bytes")
        else:
            a.out.write_bytes(data)
        print(f"{a.out.name}: DEX SHA-256 {sha(data)}")
