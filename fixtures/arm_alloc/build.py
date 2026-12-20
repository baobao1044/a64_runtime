"""Build the project-owned allocator/PLT fixture; no Android SDK or networking."""
import argparse
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent
CONSUMER, PROVIDER = "libconsumer.so", "libowned_alloc.so"


def build(out):
    out = Path(out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    if any((out / name).exists() for name in (CONSUMER, PROVIDER)):
        raise ValueError("choose a fresh output directory")
    mc = ["llvm-mc", "-triple=aarch64-linux-android", "-filetype=obj"]
    lld = shutil.which("ld.lld") or shutil.which("ld.lld.exe") or "ld.lld"
    ld = [lld, "-m", "aarch64linux", "-shared", "--hash-style=sysv", "--build-id=none",
          "--no-relax", "-z", "noexecstack", "-z", "norelro", "-z", "defs"]
    with tempfile.TemporaryDirectory(prefix="owned-arm-alloc-build-") as temp:
        scratch = Path(temp)
        provider, consumer = scratch / "markers.o", scratch / "consumer.o"
        subprocess.run([*mc, ROOT / "markers.S", "-o", provider], check=True)
        subprocess.run([*ld, "-soname", PROVIDER, provider, "-o", out / PROVIDER], check=True)
        subprocess.run([*mc, ROOT / "consumer.S", "-o", consumer], check=True)
        subprocess.run([*ld, "-soname", CONSUMER, consumer, "--no-as-needed", out / PROVIDER,
                        "-o", out / CONSUMER], check=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("out", type=Path)
    build(p.parse_args().out)
