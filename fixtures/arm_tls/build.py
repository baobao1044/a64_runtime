"""Build owned static AArch64 TLS reader and plain guest-data records."""
import argparse
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent
FILES = ("tls-read.elf", "tls42.bin", "tls99.bin")


def build(out):
    out = Path(out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    if any((out / f).exists() for f in FILES):
        raise ValueError("choose a fresh output directory")
    lld = shutil.which("ld.lld") or shutil.which("ld.lld.exe") or "ld.lld"
    with tempfile.TemporaryDirectory(prefix="owned-arm-tls-") as t:
        obj = Path(t) / "tls_read.o"
        subprocess.run(["llvm-mc", "-triple=aarch64-unknown-linux-gnu", "-filetype=obj",
                        ROOT/"tls_read.S", "-o", obj],check=True)
        subprocess.run([lld, "-m", "aarch64elf", "-static", "--build-id=none", "--strip-all",
                        "-z", "max-page-size=4096", "-T", ROOT/"tls_read.ld", "-o", out/FILES[0], obj],
                       check=True)
    for value in (42, 99):
        # A nonzero neighbouring word distinguishes LDR W0 from LDR X0.
        (out / f"tls{value}.bin").write_bytes(struct.pack("<IIQ", value, 0xfedcba98, 0x1122334455667788))


if __name__ == "__main__":
    a = argparse.ArgumentParser(description=__doc__)
    a.add_argument("out", type=Path)
    build(a.parse_args().out)
