"""Build a project-owned ELF64 AArch64 shared library; does not execute it."""
import argparse
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent


def build(out, value):
    if value not in (42, 99):
        raise ValueError("fixture value must be 42 or 99")
    with tempfile.TemporaryDirectory(prefix="relative-exec-build-") as temp:
        source = Path(temp) / "relative_exec.S"
        source.write_text((ROOT / "relative_exec.S").read_text().replace("@PAYLOAD@", str(value)), encoding="ascii")
        obj = Path(temp) / "relative_exec.o"
        subprocess.run(["llvm-mc", "-triple=aarch64-linux-android", "-filetype=obj",
                        str(source),
                        "-o", str(obj)], check=True)
        subprocess.run([shutil.which("ld.lld") or shutil.which("ld.lld.exe") or "ld.lld", "-m", "aarch64linux", "-shared", "--build-id=none",
                        "--hash-style=sysv", "-z", "noexecstack", "-z", "norelro",
                        "-soname", "librelative_exec.so", str(obj), "-o", str(out)],
                       check=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("output", type=Path)
    p.add_argument("--value", type=int, choices=(42, 99), required=True)
    args = p.parse_args()
    if args.output.exists():
        p.error("output exists; choose a new path")
    build(args.output.resolve(), args.value)
