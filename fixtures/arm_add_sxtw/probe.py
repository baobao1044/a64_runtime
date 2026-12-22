"""Compile one owned AArch64 ELF and run identical bytes before and after ADD SXTW."""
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
BASE = "5fa4b1687233a15cd5a7839fc38bfdcadf101444"
TEST_FILE = Path("tests/wave52_add_sxtw.rs")
TEST = "owned_clang_signed_address_and_inbounds_interior_index"
PREFIX = "OWNED_SXTW_PROOF "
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
    src, obj, elf = HERE / "caller.c", work / "caller.o", work / "libowned_sxtw.so"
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
    for name in ("owned_sxtw_address", "owned_sxtw_replace"):
        block = re.search(rf"^[0-9a-f]+ <{name}>:\s*\n(.*?)(?=^[0-9a-f]+ <|\Z)", dis, re.M | re.S)
        require(block is not None, f"missing linked symbol {name}")
        ops = re.findall(r"^\s*[0-9a-f]+:\s+(\w+)([^\n]*)$", block[1], re.M)
        require(len(ops) in (2, 4)
                and re.fullmatch(r"add\s+x\d+,\s*x\d+,\s*w\d+,\s*sxtw #(?:0x)?3",
                                 ops[0][0] + ops[0][1])
                and ops[-1][0] == "ret", f"{name}: expected genuine Clang SXTW #3 before RET")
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
    print("OWNED_SXTW_BUILD " + json.dumps(built, sort_keys=True))
    return elf, built


def witness(cwd, pin, elf, digest, mode):
    require(sha(elf.read_bytes()) == digest, "owned ELF changed before execution")
    p = subprocess.run(
        ("cargo", pin, "test", "--offline", "--locked", "--release", "--test",
         "wave52_add_sxtw", TEST, "--", "--ignored", "--exact", "--nocapture"),
        cwd=cwd, env=dict(os.environ, A64_OWNED_SXTW_ELF=str(elf), A64_OWNED_SXTW_MODE=mode),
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

    with tempfile.TemporaryDirectory(prefix="owned-sxtw-") as folder:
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
        require(not before["results"] and len(before["rejected_words"]) == 9
                and not after["rejected_words"] and after["changed_slots"] == [0, 2, 4]
                and after["results"] == [0x123456789ABCDEF0, 0x123456789ABCDEE8,
                                         0xFFFFFFFC00000000, 0x3FFFFFFF8, 0xFFFFFFFFFFFFFFFB, 0,
                                         0x1122, 0x5566, 0x99AA]
                and after["retired"] == 24, "same signed ELF baseline/candidate mismatch")
        if windows:
            require(after["native_entries"] == 9 and after["compiled_blocks"] == 9
                    and after["interpreter_steps"] == 0, "not full native execution")
        else:
            require(after["native_entries"] == after["compiled_blocks"] == 0
                    and after["interpreter_steps"] == 24, "not full reference execution")
        a.out.parent.mkdir(parents=True, exist_ok=True)
        with a.out.open("x", encoding="utf-8") as f:
            json.dump({"baseline": BASE, "candidate": head, "host": a.triple, "elf": compiled,
                       "before": before, "after": after}, f, indent=2)
            f.write("\n")

        unsigned = runpy.run_path(str(HERE.parent / "arm_add_uxtw" / "probe.py"))
        original_once = runpy.run_path(str(HERE.parent / "arm_pthread_once_original" / "replay.py"))
        control_u, control_p = Path(folder) / "unsigned", Path(folder) / "original-once"
        control_u.mkdir()
        control_p.mkdir()
        u, u_build = unsigned["build"](control_u, pin, a.triple)
        u_row = unsigned["witness"](ROOT, pin, u, u_build["elf_sha256"], "after")
        require(u_row["results"] == [0x123456789ABCDEF0, 0x123456789ABCDEF8, 0x400000000,
                                    0x7FFFFFFF8, 0, 0x5566] and u_row["retired"] == 14,
                "previous unchanged UXTW Clang caller regressed")
        original, orig_build = original_once["build_once"](control_p, "20.1.8" if windows else "18.1.3")
        p_row = original_once["witness"](ROOT, pin, original, orig_build["elf_sha256"])
        require(p_row["returncode"] == 0 and not p_row["decode_stops"] and len(p_row["proofs"]) == 1,
                "original byte-identical-source pthread_once regression")
        once = p_row["proofs"][0]
        require(once["init_counts"] == [1, 1] and once["distinct_story_tids"] == 4
                and once["retry_before"] == [0, 1, 0x9abc, 0]
                and once["retry_after"] == [2, 2, 0x9abc, 0xdef0]
                and once["abort_resources_restored"], "original cooperative pthread behavior differed")
        for control in (u_row, once):
            if windows:
                require(control["native_entries"] > 0 and control["interpreter_steps"] == 0,
                        "previous control no longer entirely native")
            else:
                require(control["native_entries"] == 0 and control["interpreter_steps"] == control["retired"],
                        "previous control no longer entirely interpreted")
        require(not git(ROOT, "status", "--porcelain", "--untracked-files=no"),
                "candidate files were altered by tests")
        with a.out.with_name("exact-prior-controls.json").open("x", encoding="utf-8") as f:
            json.dump({"candidate": head, "host": a.triple, "uxtw_elf": u_build, "uxtw": u_row,
                       "original_once_elf": orig_build, "original_once": once}, f, indent=2)
            f.write("\n")


if __name__ == "__main__":
    main()
