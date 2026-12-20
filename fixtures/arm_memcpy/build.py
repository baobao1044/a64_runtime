"""Build the owned ARM64 memcpy caller and C provider; no platform SDK needed."""
import argparse
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent
CONSUMER = "libconsumer.so"
PROVIDER = "libowned_memcpy_support.so"


def build(out):
    out = Path(out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    if any((out / f).exists() for f in (CONSUMER, PROVIDER)):
        raise ValueError("choose a fresh directory; no overwrite")
    lld = shutil.which("ld.lld") or shutil.which("ld.lld.exe") or "ld.lld"
    link = [lld, "-m", "aarch64linux", "-shared", "--hash-style=sysv", "--build-id=none",
            "--no-relax", "-z", "noexecstack", "-z", "norelro", "-z", "defs"]
    with tempfile.TemporaryDirectory(prefix="owned-arm-memcpy-build-") as tmp:
        work = Path(tmp)
        c = work / "caller.o"
        p = work / "provider.o"
        subprocess.run(["clang", "--target=aarch64-linux-android", "-c", "-Oz", "-ffreestanding",
                        "-fno-builtin", "-fno-stack-protector", "-fno-ident", "-fno-unwind-tables",
                        "-fno-asynchronous-unwind-tables", "-fno-vectorize", "-fno-slp-vectorize",
                        "-fPIC", ROOT / "provider.c", "-o", p], check=True)
        subprocess.run([*link, "-soname", PROVIDER, p, "-o", out / PROVIDER], check=True)
        subprocess.run(["llvm-mc", "-triple=aarch64-linux-android", "-filetype=obj",
                        ROOT / "consumer.S", "-o", c], check=True)
        subprocess.run([*link, "-soname", CONSUMER, c, "--no-as-needed", out / PROVIDER,
                        "-o", out / CONSUMER], check=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("output", type=Path)
    build(p.parse_args().output)
