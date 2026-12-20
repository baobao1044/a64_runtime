"""Compile the owned click/native-argument DEX and LLVM provider; JVM uses a nonpackaged double."""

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
NATIVE = runpy.run_path(str(ROOT.parent / "signed_jni_plt" / "build_fixture.py"))
run, require, sha = (ORIGINAL[k] for k in ("run", "require", "sha"))
STD = ORIGINAL["STD"]
EVENTS = ["initial=0,calls=0,arg=-1", "wrong1=0,calls=0,arg=-1", "click1=8,calls=1,arg=1",
          "wrong2=8,calls=1,arg=1", "click2=9,calls=2,arg=2"]
ARM_WORDS = (0x11001c40, 0xd65f03c0)


def check_dex(raw):
    require(raw[:8] == b"dex\n035\0" and hashlib.sha1(raw[32:]).digest() == raw[12:32] and
            struct.unpack_from("<I", raw, 8)[0] == zlib.adler32(raw[12:]) and
            struct.unpack_from("<I", raw, 96)[0] == 2, "expected the two genuine D8 classes")


def check_provider(raw):
    old = NATIVE["owned_elf"]("libprovider42.so").read_bytes()
    require(raw[:7] == b"\x7fELF\x02\x01\x01" and struct.unpack_from("<HH", raw, 16) == (3, 183),
            "expected AArch64 ET_DYN")
    # Identical LLD layout/symbol tables; only the 4-byte leaf instruction can change.
    text = 0x1fc
    require(raw[:text] == old[:text] and raw[text + 4:] == old[text + 4:] and
            struct.unpack_from("<2I", raw, text) == ARM_WORDS,
            "provider is not the exact prior layout with only ADD W0,W2,#7 and RET")


def compile_inputs(javac, java, d8, temp):
    d8 = d8.resolve()
    require(sha(d8.read_bytes()) == STD["D8_SHA"], "unexpected D8 pin")
    temp.mkdir(parents=True)
    stubs, compiled, oracle, dexout = (temp / n for n in ("stubs", "compiled", "oracle", "dex"))
    for folder in (stubs, compiled, oracle, dexout):
        folder.mkdir()
    stub_shared = [p for p in sorted(ORIGINAL["SHARED_STUBS"].rglob("*.java")) if p.name != "View.java"]
    stub_private = sorted((CLICK / "stubs").rglob("*.java"))
    cmd = [javac, "--release", "8", "-g:none"]
    run([*cmd, "-d", stubs, *stub_shared, *stub_private])
    run([*cmd, "-classpath", stubs, "-d", compiled, ROOT / "MainActivity.java", ROOT / "Smoke.java"])
    cpath = os.pathsep.join(map(str, (compiled, stubs)))
    run([*cmd, "-classpath", cpath, "-d", oracle, ROOT / "oracle/Smoke.java", ROOT / "oracle/Oracle.java"])
    require(not (oracle / "com/example/clickfixture/MainActivity.class").exists(), "JVM must use packaged Activity source")
    events = run([java, "-cp", f"{oracle}{os.pathsep}{cpath}", "Oracle"]).splitlines()
    require(events == EVENTS, "JVM test double did not receive changing click arguments")
    lib = temp / "compile-only.jar"
    with zipfile.ZipFile(lib, "w") as archive:
        for f in sorted(stubs.rglob("*.class")):
            archive.write(f, f.relative_to(stubs).as_posix())
    run([java, "-cp", d8, "com.android.tools.r8.D8", "--release", "--min-api", "21", "--lib", lib,
         "--output", dexout, compiled / "com/example/clickfixture/MainActivity.class",
         compiled / "com/example/nativefixture/Smoke.class"])
    dex = (dexout / "classes.dex").read_bytes()
    check_dex(dex)
    obj, out = temp / "provider.o", temp / "libprovider.so"
    run(["llvm-mc", "-triple=aarch64-linux-android", "-filetype=obj", ROOT / "provider.S", "-o", obj])
    lld = shutil.which("ld.lld") or shutil.which("ld.lld.exe") or "ld.lld"
    run([lld, "-m", "aarch64linux", "-shared", "--build-id=none", "--hash-style=sysv", "--no-relax",
         "-z", "noexecstack", "-z", "norelro", "-z", "defs", "-soname", "libprovider.so", obj, "-o", out])
    provider = out.read_bytes()
    check_provider(provider)
    return dex, provider, events


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--jdk", type=Path, required=True)
    ap.add_argument("--d8", type=Path, required=True)
    ap.add_argument("--out", type=Path, default=ROOT)
    a = ap.parse_args()
    java, javac = (shutil.which(t, path=str(a.jdk.resolve() / "bin")) for t in ("java", "javac"))
    require(java and javac, "JDK tools unavailable")
    a.out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="owned-click-arg-inputs-") as td:
        dex, provider, events = compile_inputs(javac, java, a.d8, Path(td) / "work")
        for name, bytes_ in [("classes.dex", dex), ("libprovider.so", provider)]:
            path = a.out / name
            if path.exists():
                require(bytes_ == path.read_bytes(), "refusing to overwrite different fixture input")
            else:
                path.write_bytes(bytes_)
            print(f"{name}: SHA-256 {sha(bytes_)}")
        print(f"JVM test-double events: {events}")
