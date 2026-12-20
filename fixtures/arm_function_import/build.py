"""Build owner-controlled AArch64 PLT consumer and variant function providers."""
import argparse
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent
FILES = ("libconsumer.so", "libprovider42.so", "libprovider99.so")


def build(out, link_against=42):
    out = Path(out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    if any((out / f).exists() for f in FILES):
        raise ValueError("use a fresh output directory")
    mc = ["llvm-mc", "-triple=aarch64-linux-android", "-filetype=obj"]
    lld = shutil.which("ld.lld") or shutil.which("ld.lld.exe") or "ld.lld"
    ld = [lld, "-m", "aarch64linux", "-shared", "--build-id=none", "--hash-style=sysv",
          "--no-relax", "-z", "noexecstack", "-z", "norelro", "-z", "defs"]
    with tempfile.TemporaryDirectory(prefix="arm-function-import-build-") as tmp:
        work = Path(tmp)
        for value in (42, 99):
            src, obj = work / "provider.S", work / "provider.o"
            src.write_text((ROOT / "provider.S").read_text().replace("@PAYLOAD@", str(value)), encoding="ascii")
            subprocess.run([*mc, src, "-o", obj], check=True)
            subprocess.run([*ld, "-soname", "libprovider.so", obj, "-o", out / f"libprovider{value}.so"], check=True)

        obj = work / "consumer.o"
        subprocess.run([*mc, ROOT / "consumer.S", "-o", obj], check=True)
        subprocess.run([*ld, "-soname", "libconsumer.so", obj, "--no-as-needed",
                        out / f"libprovider{link_against}.so", "-o", out / "libconsumer.so"], check=True)


if __name__ == "__main__":
    a = argparse.ArgumentParser(description=__doc__)
    a.add_argument("output", type=Path)
    a.add_argument("--link-against", type=int, choices=(42, 99), default=42)
    args = a.parse_args()
    build(args.output, args.link_against)
