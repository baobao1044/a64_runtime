"""Build an unsigned APK from actual javac classfiles and unmodified Google D8 output.
No downloads; requires a JDK and an existing copy of the pinned r8lib.jar."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import zipfile
import zlib

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT / "src/com/example/standard/Smoke.java"
PKG = "com.example.standard"
DESC = "Lcom/example/standard/Smoke;"
D8_SHA = "59753e70a74f918389cc87f1b7d66b5c0862932559167425708ded159e3de439"
URL = "https://storage.googleapis.com/r8-releases/raw/8.3.37/r8lib.jar"


def run(args):
    res = subprocess.run([str(a) for a in args], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if res.returncode:
        raise RuntimeError(res.stdout or f"command failed: {args[0]}")
    return res.stdout.strip()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def manifest():
    # A binary XML document representing <manifest package="com.example.standard"><application/></manifest>.
    none = 0xffffffff
    def p(f, *args): return struct.pack("<" + f, *args)
    def chunk(tag, hs, content): return p("HHI", tag, hs, 8 + len(content)) + content
    ss = ["manifest", "package", PKG, "application"]
    raw = bytearray()
    offsets = []
    for s in ss:
        offsets.append(len(raw))
        encoded = s.encode("ascii")
        raw.extend(bytes([len(s), len(encoded)]) + encoded + b"\0")
    raw.extend(bytes(-len(raw) % 4))
    offsets = b"".join(p("I", n) for n in offsets)
    pool = chunk(1, 28, p("5I", len(ss), 0, 0x100, 28+len(offsets), 0) + offsets + raw)
    def node(tag, detail): return chunk(tag, 16, p("II", 1, none) + detail)
    def start(i, attrs=()):
        return node(0x102, p("II6H", none, i, 20, 20, len(attrs), 0, 0, 0) + b"".join(attrs))
    def end(i): return node(0x103, p("II", none, i))
    pkg = p("IIIHBBI", none, 1, 2, 8, 0, 3, 2)
    return chunk(3, 8, pool + start(0, (pkg,)) + start(3) + end(3) + end(0))


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--jdk", required=True, type=Path, help="JDK home directory")
    ap.add_argument("--d8", required=True, type=Path, help="official pinned r8lib.jar")
    ap.add_argument("--runtime", type=Path, help="also check actual Rust CLI outputs against Java")
    ap.add_argument("--out", type=Path, default=ROOT / "standard-smoke.apk")
    a = ap.parse_args()
    javac = shutil.which("javac", path=str(a.jdk / "bin"))
    java = shutil.which("java", path=str(a.jdk / "bin"))
    if not javac or not java: raise ValueError("JDK must provide java and javac")
    if digest(a.d8.read_bytes()) != D8_SHA: raise ValueError("D8 SHA-256 mismatch")
    with tempfile.TemporaryDirectory(prefix="baobao-android-standard-") as temp:
        work = Path(temp)
        classes = work / "classes"
        dexdir = work / "dex"
        classes.mkdir()
        dexdir.mkdir()
        cf = classes / "com/example/standard/Smoke.class"
        run([javac, "--release", "8", "-g:none", "-d", classes, SOURCE])
        driver = work / "Oracle.java"
        driver.write_text("public class Oracle { public static void main(String[] a) {"
            "System.out.println(com.example.standard.Smoke.answer());"
            "System.out.println(com.example.standard.Smoke.control());}}", encoding="ascii")
        run([javac, "--release", "8", "-g:none", "-classpath", classes, "-d", classes, driver])
        oracle = list(map(int, run([java, "-cp", classes, "Oracle"]).splitlines()))
        if oracle != [42, -17]: raise ValueError(f"unexpected Java oracle: {oracle}")
        run([java, "-cp", a.d8, "com.android.tools.r8.D8", "--release", "--min-api", "21",
             "--output", dexdir, cf])
        dex = (dexdir / "classes.dex").read_bytes()
        if dex[:8] != b"dex\n035\0" or dex[12:32] != hashlib.sha1(dex[32:]).digest():
            raise ValueError("invalid DEX version or DEX SHA1")
        if struct.unpack_from("<I", dex, 8)[0] != zlib.adler32(dex[12:]):
            raise ValueError("invalid DEX checksum")
        with zipfile.ZipFile(a.out, "w") as z:
            for name, data in [("AndroidManifest.xml", manifest()), ("classes.dex", dex)]:
                info = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
                info.create_system = 3
                info.external_attr = 0o100644 << 16
                z.writestr(info, data, compress_type=zipfile.ZIP_STORED)
        results = {}
        if a.runtime:
            for name, expected in zip(("answer", "control"), oracle):
                out = run([a.runtime.resolve(), "apk-dex", a.out, DESC, name])
                if f"{DESC}->{name}()I result={expected}" not in out.splitlines()[-1]:
                    raise ValueError(f"JVM/guest discrepancy: {out}")
                results[name] = out
        print(json.dumps({"javac": run([javac, "-version"]), "d8": run([java, "-cp", a.d8,
            "com.android.tools.r8.D8", "--version"]), "d8_url": URL, "d8_sha256": D8_SHA,
            "source_sha256": digest(SOURCE.read_bytes()), "class_sha256": digest(cf.read_bytes()),
            "dex_version": "035", "dex_sha256": digest(dex), "apk_sha256": digest(a.out.read_bytes()),
            "jvm_oracle": oracle, "runtime": results}, ensure_ascii=True, indent=2))


if __name__ == "__main__":
    main()
