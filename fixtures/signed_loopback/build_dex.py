"""Compile-only javac/D8 of the owned probe, never run the Java application or its socket code."""

import argparse
import hashlib
from pathlib import Path
import runpy
import shutil
import struct
import tempfile
import zlib


ROOT = Path(__file__).resolve().parent
STD = runpy.run_path(str(ROOT.parent / "standard" / "build_fixture.py"))
SIG = runpy.run_path(str(ROOT.parent / "signed_splits" / "build_fixture.py"))
run, sha, require = (SIG[k] for k in ("run", "sha", "require"))


def check_dex(raw):
    require(raw[:8] == b"dex\n035\0" and hashlib.sha1(raw[32:]).digest() == raw[12:32]
            and struct.unpack_from("<I", raw, 8)[0] == zlib.adler32(raw[12:])
            and struct.unpack_from("<I", raw, 96)[0] == 1, "unexpected D8 output")


def compile_probe(javac, java, d8, temp):
    d8 = d8.resolve()
    require(sha(d8.read_bytes()) == STD["D8_SHA"], "unexpected D8 pin")
    classes, dexout = temp / "classes", temp / "d8"
    classes.mkdir(parents=True)
    dexout.mkdir()
    run([javac, "--release", "8", "-g:none", "-d", classes, ROOT / "NetworkProbe.java"])
    cls = classes / "com/example/netfixture/NetworkProbe.class"
    run([java, "-cp", d8, "com.android.tools.r8.D8", "--release", "--min-api", "21", "--output", dexout, cls])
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
    with tempfile.TemporaryDirectory(prefix="owned-loopback-d8-") as td:
        raw = compile_probe(javac, java, a.d8, Path(td))
        if a.out.exists():
            require(a.out.read_bytes() == raw, "refusing to overwrite different DEX bytes")
        else:
            a.out.write_bytes(raw)
        print(f"{a.out.name}: SHA-256 {sha(raw)}; compile only, no network code executed")
