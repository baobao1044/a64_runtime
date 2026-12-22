"""Compile one owned AArch64 ELF and run identical bytes before and after ADD UXTW."""
import argparse
import json
import os
from pathlib import Path
import platform
import re
import runpy
import shutil
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BASE = "6521c2195c1272b52896a8e3f7d2b05f69d07aff"
TEST_FILE = Path("tests/wave50_add_uxtw.rs")
TEST = "owned_clang_linked_address_and_array_replace"
PREFIX = "OWNED_UXTW_PROOF "
TSD = runpy.run_path(str(HERE.parent / "arm_pthread_tsd" / "probe.py"))
llvm, require, git, sha, run = (TSD[k] for k in ("llvm", "require", "git", "sha", "run"))


def build(work, pin, triple):
    clang, objdump = llvm("clang"), llvm("llvm-objdump")
    require(clang and objdump, "official Clang and LLVM objdump required")
    if lld := llvm("ld.lld"):
        ld = (lld,)
    else:
        sysroot = Path(run(ROOT, "rustc", pin, "--print", "sysroot").strip())
        lld = sysroot / "lib" / "rustlib" / triple / "bin" / (
            "rust-lld.exe" if triple.endswith("-msvc") else "rust-lld")
        require(lld.is_file(), "official LLD or pinned rust-lld required")
        ld = (str(lld), "-flavor", "gnu")
    src, obj, elf = HERE / "caller.c", work / "caller.o", work / "libowned_uxtw.so"
    run(ROOT, clang, "--target=aarch64-unknown-linux-gnu", "-O2", "-ffreestanding",
        "-fPIC", "-mgeneral-regs-only", "-fno-builtin", "-fno-stack-protector", "-fno-ident",
        "-fno-unwind-tables", "-fno-asynchronous-unwind-tables", "-fno-addrsig",
        "-Wall", "-Wextra", "-Werror", "-c", str(src), "-o", str(obj), timeout=30)
    run(ROOT, *ld, "-m", "aarch64linux", "-shared", "--build-id=none", "--hash-style=sysv",
        "--no-relax", "-z", "noexecstack", "-z", "relro", "-z", "now", "-soname", elf.name,
        str(obj), "-o", str(elf), timeout=30)
    raw = elf.read_bytes()
    require(raw[:7] == b"\x7fELF\x02\x01\x01" and struct.unpack_from("<HH", raw, 16) == (3, 183),
            "expected an actual linked AArch64 ELF64 DSO")
    dis = run(ROOT, objdump, "--disassemble", "--no-show-raw-insn", str(elf), timeout=30)
    entries = {}
    for name in ("owned_uxtw_address", "owned_uxtw_replace"):
        block = re.search(rf"^[0-9a-f]+ <{name}>:\s*\n(.*?)(?=^[0-9a-f]+ <|\Z)", dis, re.M | re.S)
        require(block is not None, f"missing linked symbol {name}")
        ops = re.findall(r"^\s*[0-9a-f]+:\s+(\w+)([^\n]*)$", block[1], re.M)
        require(len(ops) in (2, 4)
                and re.fullmatch(r"add\s+x\d+,\s*x\d+,\s*w\d+,\s*uxtw #(?:0x)?3",
                                 ops[0][0] + ops[0][1])
                and ops[-1][0] == "ret", f"{name}: expected genuine Clang UXTW #3 before RET")
        if name.endswith("replace"):
            require([op for op, _ in ops[1:-1]] == ["ldr", "str"], "array access must load then store")
        else:
            require(len(ops) == 2, "the arithmetic path must not dereference its value")
        entries[name] = [op + operands for op, operands in ops]
    built = {"clang": run(ROOT, clang, "--version", timeout=30).splitlines()[0],
             "lld": run(ROOT, *ld, "--version", timeout=30).splitlines()[0],
             "elf_bytes": len(raw), "elf_sha256": sha(raw),
             "source_text_sha256": sha(src.read_text(encoding="utf-8").encode("utf-8")),
             "linked_disassembly": entries}
    print("OWNED_UXTW_BUILD " + json.dumps(built, sort_keys=True))
    return elf, built


def witness(cwd, pin, elf, digest, mode):
    require(sha(elf.read_bytes()) == digest, "owned ELF changed before execution")
    p = subprocess.run(
        ("cargo", pin, "test", "--offline", "--locked", "--release", "--test",
         "wave50_add_uxtw", TEST, "--", "--ignored", "--exact", "--nocapture"),
        cwd=cwd, env=dict(os.environ, A64_OWNED_UXTW_ELF=str(elf), A64_OWNED_UXTW_MODE=mode),
        stdout=subprocess.PIPE, timeout=500, text=True, encoding="utf-8")
    print(p.stdout, end="")
    require(p.returncode == 0, f"{mode}: owned guest witness failed")
    rows = [json.loads(s.removeprefix(PREFIX)) for s in p.stdout.splitlines() if s.startswith(PREFIX)]
    require(len(rows) == 1 and rows[0]["mode"] == mode and sha(elf.read_bytes()) == digest,
            f"{mode}: missing exact proof or owned ELF changed")
    return rows[0]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--baseline", required=True, type=Path)
    p.add_argument("--triple", required=True, choices=("x86_64-pc-windows-msvc", "x86_64-unknown-linux-gnu"))
    p.add_argument("--out", required=True, type=Path)
    a = p.parse_args()
    windows = a.triple.endswith("-msvc")
    require(platform.system() == ("Windows" if windows else "Linux"), "wrong host OS")
    pin = f"+1.100.1-{a.triple}"
    require(f"host: {a.triple}" in run(ROOT, "rustc", pin, "-Vv").splitlines(), "wrong Rust host")
    baseline = a.baseline.resolve()
    require(baseline != ROOT and git(baseline, "rev-parse", "HEAD") == BASE
            and not git(baseline, "status", "--porcelain"), "expected a separate clean exact baseline")
    head = git(ROOT, "rev-parse", "HEAD")
    require(head != BASE and git(ROOT, "merge-base", BASE, head) == BASE
            and not git(ROOT, "status", "--porcelain", "--untracked-files=no"),
            "expected a clean descendant of reviewed public base")
    require(git(ROOT, "diff", "--name-only", BASE, head, "--", "src").splitlines() == ["src/guest_dbt.rs"],
            "unrelated runtime paths changed")

    with tempfile.TemporaryDirectory(prefix="owned-uxtw-") as folder:
        elf, compiled = build(Path(folder), pin, a.triple)
        copied_observer = baseline / TEST_FILE
        require(not copied_observer.exists(), "baseline observer already exists")
        try:
            shutil.copyfile(ROOT / TEST_FILE, copied_observer)
            before = witness(baseline, pin, elf, compiled["elf_sha256"], "before")
        finally:
            copied_observer.unlink(missing_ok=True)
            require(not git(baseline, "status", "--porcelain"), "baseline files not restored")
        after = witness(ROOT, pin, elf, compiled["elf_sha256"], "after")
        require(not before["results"] and len(before["rejected_words"]) == 6
                and not after["rejected_words"]
                and after["results"] == [0x123456789ABCDEF0, 0x123456789ABCDEF8, 0x400000000,
                                         0x7FFFFFFF8, 0, 0x5566]
                and after["retired"] == 14, "same-ELF baseline/candidate mismatch")
        if windows:
            require(after["native_entries"] == 6 and after["compiled_blocks"] == 6
                    and after["interpreter_steps"] == 0, "not a full native execution of all fixture cases")
        else:
            require(after["native_entries"] == after["compiled_blocks"] == 0
                    and after["interpreter_steps"] == 14, "not a full reference execution")
        a.out.parent.mkdir(parents=True, exist_ok=True)
        with a.out.open("x", encoding="utf-8") as f:
            json.dump({"baseline": BASE, "candidate": head, "host": a.triple, "elf": compiled,
                       "before": before, "after": after}, f, indent=2)
            f.write("\n")


if __name__ == "__main__":
    main()
