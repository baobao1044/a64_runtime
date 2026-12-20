"""Compile owned click+JNI Java; JVM checks identical Activity bytes with a separate Smoke test double."""

import argparse
import hashlib
import os
from pathlib import Path
import runpy
import shutil
import struct
import tempfile
import zipfile
import zlib


ROOT = Path(__file__).resolve().parent
CLICK = ROOT.parent / "signed_click"
ORIGINAL = runpy.run_path(str(CLICK / "build_dex.py"))
PRODUCTION_SMOKE = ROOT.parent / "signed_ui_jni" / "Smoke.java"
run, require, sha = (ORIGINAL[k] for k in ("run", "require", "sha"))
STD = ORIGINAL["STD"]
ORACLES = {str(n): ["initial=0", "wrong1=0", f"click1={n + 1}", f"wrong2={n + 1}", f"click2={n + 2}"]
           for n in (42, 99)}


def check_dex(raw):
    require(raw[:8] == b"dex\n035\0" and hashlib.sha1(raw[32:]).digest() == raw[12:32] and
            struct.unpack_from("<I", raw, 8)[0] == zlib.adler32(raw[12:]) and
            struct.unpack_from("<I", raw, 96)[0] == 2, "expected unmodified two-class DEX035")


def compile_combined(javac, java, d8, temp):
    d8 = d8.resolve()
    require(sha(d8.read_bytes()) == STD["D8_SHA"], "unexpected D8 pin")
    require(PRODUCTION_SMOKE.read_bytes() == (ROOT.parent / "signed_jni_plt" / "Smoke.java").read_bytes(),
            "production JNI source not identical to prior owned source")
    temp.mkdir(parents=True)
    stubs, compiled, oracle, dexout = (temp / name for name in ("stubs", "compiled", "oracle", "dex"))
    for folder in (stubs, compiled, oracle, dexout):
        folder.mkdir()
    stub_shared = [p for p in sorted(ORIGINAL["SHARED_STUBS"].rglob("*.java")) if p.name != "View.java"]
    stub_private = sorted((CLICK / "stubs").rglob("*.java"))
    cmd = [javac, "--release", "8", "-g:none"]
    run([*cmd, "-d", stubs, *stub_shared, *stub_private])
    run([*cmd, "-classpath", stubs, "-d", compiled, ROOT / "MainActivity.java", PRODUCTION_SMOKE])
    cpath = os.pathsep.join(map(str, (compiled, stubs)))
    run([*cmd, "-classpath", cpath, "-d", oracle, ROOT / "oracle/Smoke.java", ROOT / "oracle/Oracle.java"])
    require(not (oracle / "com/example/clickfixture/MainActivity.class").exists(),
            "oracle must use the exact Activity.class also passed to D8")
    values = {}
    for n, expected in ORACLES.items():
        events = run([java, "-cp", f"{oracle}{os.pathsep}{cpath}", "Oracle", n]).splitlines()
        require(events == expected, f"JVM click+test-double oracle mismatch for {n}")
        values[n] = events
    lib = temp / "compile-only.jar"
    with zipfile.ZipFile(lib, "w") as archive:
        for f in sorted(stubs.rglob("*.class")):
            archive.write(f, f.relative_to(stubs).as_posix())
    run([java, "-cp", d8, "com.android.tools.r8.D8", "--release", "--min-api", "21", "--lib", lib,
         "--output", dexout, compiled / "com/example/clickfixture/MainActivity.class",
         compiled / "com/example/nativefixture/Smoke.class"])
    dex = (dexout / "classes.dex").read_bytes()
    check_dex(dex)
    return dex, values


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--jdk", type=Path, required=True)
    ap.add_argument("--d8", type=Path, required=True)
    ap.add_argument("--out", type=Path, default=ROOT / "classes.dex")
    a = ap.parse_args()
    java, javac = (shutil.which(t, path=str(a.jdk.resolve() / "bin")) for t in ("java", "javac"))
    require(java and javac, "JDK tools unavailable")
    with tempfile.TemporaryDirectory(prefix="owned-click-jni-d8-") as td:
        raw, events = compile_combined(javac, java, a.d8, Path(td) / "work")
        if a.out.exists():
            require(raw == a.out.read_bytes(), "refusing to overwrite different DEX bytes")
        else:
            a.out.write_bytes(raw)
        print(f"{a.out.name}: SHA-256 {sha(raw)}")
        print(f"JVM with test-double Smoke (not DEX): {events}")
