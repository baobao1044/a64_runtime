"""Build real Clang C TLS objects and matching AArch64 ET_EXECs using LLD."""
import argparse
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent
FILES = ("tls42.elf", "tls99.elf", "tls42.o")


def build(out):
    out = Path(out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    if any((out / f).exists() for f in FILES):
        raise ValueError("choose an empty output directory")
    lld = shutil.which("ld.lld") or shutil.which("ld.lld.exe") or "ld.lld"
    with tempfile.TemporaryDirectory(prefix="owned-arm-pt-tls-") as temp:
        for value in (42, 99):
            obj = Path(temp) / "reader.o"
            subprocess.run(["clang", "--target=aarch64-unknown-linux-gnu", "-c", "-Oz", "-ffreestanding",
                            "-fno-builtin", "-fno-stack-protector", "-fno-ident",
                            "-fno-unwind-tables", "-fno-asynchronous-unwind-tables",
                            "-fno-pic", "-fno-pie", "-ftls-model=local-exec",
                            f"-DTLS_INITIAL={value}", ROOT/"reader.c", "-o", obj],check=True)
            subprocess.run([lld, "-m", "aarch64elf", "-static", "--build-id=none", "--no-relax",
                            "-z", "max-page-size=4096", "-T", ROOT/"reader.ld",
                            "-o", out/f"tls{value}.elf", obj],check=True)
            if value == 42:
                shutil.copyfile(obj,out/"tls42.o")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("out", type=Path)
    build(p.parse_args().out)
