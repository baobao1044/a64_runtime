"""Rebuild the owned AArch64 fixture in a scratch directory; no guest code runs."""
import argparse
from pathlib import Path
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent


def build(out):
    with tempfile.TemporaryDirectory() as td:
        obj = Path(td) / "relative.o"
        subprocess.run(["llvm-mc", "-triple=aarch64-linux-android", "-filetype=obj",
                        str(HERE / "relative.S"), "-o", str(obj)], check=True)
        subprocess.run([shutil.which("ld.lld") or shutil.which("ld.lld.exe") or "ld.lld", "-m", "aarch64linux", "-shared", "--build-id=none",
                        "--hash-style=sysv", "-z", "noexecstack", "-z", "norelro",
                        "-soname", "librelative.so", str(obj), "-o", str(out)], check=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("output", type=Path, help="new file to create; existing files are not replaced")
    output = p.parse_args().output.resolve()
    if output.exists():
        p.error("output exists; choose a new path")
    build(output)
