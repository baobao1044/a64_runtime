"""Build a PIC consumer against a pinned project-owned provider; no network."""
import argparse
import hashlib
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent
PROVIDERS = {
    42: "e388fef0faa9009a136d527875ca0fe0978ccf9f9471f5b6c3fc568e189cff3e",
    99: "90fec7a73fe38129c73d3392cc93d1b0b9506bdcd84c0bc9f771428734e771b9",
}


def provider(value):
    p = ROOT.parent / "arm_import" / f"libprovider{value}.so"
    if hashlib.sha256(p.read_bytes()).hexdigest() != PROVIDERS[value]:
        raise ValueError("project-owned provider digest mismatch")
    return p


def build(out, value=42):
    out = Path(out).resolve()
    p = provider(value)
    if out.exists():
        raise ValueError("output exists; choose a new path")
    lld = shutil.which("ld.lld") or shutil.which("ld.lld.exe") or "ld.lld"
    with tempfile.TemporaryDirectory(prefix="arm-pic-import-build-") as tmp:
        obj = Path(tmp) / "consumer.o"
        subprocess.run(["llvm-mc", "-triple=aarch64-linux-android", "-filetype=obj",
                        ROOT / "consumer.S", "-o", obj], check=True)
        subprocess.run([lld, "-m", "aarch64linux", "-shared", "--build-id=none", "--hash-style=sysv",
                        "--no-relax", "-z", "noexecstack", "-z", "norelro", "-z", "defs",
                        "-soname", "libconsumer.so", obj, "--no-as-needed", p, "-o", out],
                       check=True)


if __name__ == "__main__":
    a = argparse.ArgumentParser(description=__doc__)
    a.add_argument("output", type=Path)
    a.add_argument("--provider", type=int, choices=(42, 99), default=42)
    args = a.parse_args()
    build(args.output, args.provider)
