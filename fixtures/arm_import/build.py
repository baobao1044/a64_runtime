"""Build three first-party ELF fixture files with LLVM, no network."""
import argparse
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent
FILES = ("libconsumer.so", "libprovider42.so", "libprovider99.so")


def build(out):
    out = Path(out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    if any((out / f).exists() for f in FILES):
        raise ValueError("use an empty output directory; existing fixtures are not replaced")
    llvm_mc = ["llvm-mc", "-triple=aarch64-linux-android", "-filetype=obj"]
    lld = shutil.which("ld.lld") or shutil.which("ld.lld.exe") or "ld.lld"
    ld = [lld, "-m", "aarch64linux", "-shared", "--build-id=none", "--hash-style=sysv",
          "--no-relax", "-z", "noexecstack", "-z", "norelro", "-z", "defs"]
    with tempfile.TemporaryDirectory(prefix="arm-import-build-") as tmp:
        scratch = Path(tmp)
        for value in (42, 99):
            src = scratch / "provider.S"
            src.write_text((ROOT / "provider.S").read_text().replace("@PAYLOAD@", str(value)), encoding="ascii")
            obj = scratch / "provider.o"
            subprocess.run([*llvm_mc, src, "-o", obj], check=True)
            subprocess.run([*ld, "-soname", "libprovider.so", obj, "-o", out / f"libprovider{value}.so"], check=True)
        obj = scratch / "consumer.o"
        subprocess.run([*llvm_mc, ROOT / "consumer.S", "-o", obj], check=True)
        subprocess.run([*ld, "-soname", "libconsumer.so", obj, "--no-as-needed",
                        out / "libprovider42.so", "-o", out / "libconsumer.so"], check=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("output_dir", type=Path)
    build(p.parse_args().output_dir)
