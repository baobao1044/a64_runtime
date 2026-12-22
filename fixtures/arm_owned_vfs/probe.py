"""Run one owned ARM64 VFS call story on exact Wave52 and this test-only revision."""
import argparse
import json
import os
from pathlib import Path
import platform
import re
import runpy
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BASE = "9be2b3df41314f0222e6d5e6b0326e0ab4a265b2"
PREFIX = "OWNED_VFS_PROOF "
TEST = "bionic_jni_bridge::owned_vfs::owned_clang_vfs_open_descriptions_alias_and_eof"
SRC = "src/bionic_jni_bridge.rs"
TEST_PATH = "fixtures/arm_owned_vfs/owned_vfs.rs"
SUFFIX = '\n#[cfg(test)]\n#[path = "../fixtures/arm_owned_vfs/owned_vfs.rs"]\nmod owned_vfs;\n'
TSD = runpy.run_path(str(HERE.parent / "arm_pthread_tsd" / "probe.py"))
llvm, require, git, sha, run = (TSD[k] for k in ("llvm", "require", "git", "sha", "run"))
CALLS = {"open": 3, "read": 8, "syscall": 1, "lseek": 8, "close": 4}
SCALARS = [3, 2, 3, 2, 5, 6, 6, 3, 0, 4, 10, 0, 0, 5, 0, 0, 0, 4, 4, 0]


def build(work, pin, triple):
    clang, objdump = llvm("clang"), llvm("llvm-objdump")
    require(clang and objdump, "official Clang and LLVM objdump with AArch64 support required")
    if lld := llvm("ld.lld"):
        ld = (lld,)
    else:
        sysroot = Path(run(ROOT, "rustc", pin, "--print", "sysroot").strip())
        tool = "rust-lld.exe" if triple.endswith("-msvc") else "rust-lld"
        lld = sysroot / "lib" / "rustlib" / triple / "bin" / tool
        require(lld.is_file(), "official LLD or pinned rust-lld required")
        ld = (str(lld), "-flavor", "gnu")
    source, obj, elf = HERE / "caller.c", work / "caller.o", work / "libowned_vfs.so"
    run(ROOT, clang, "--target=aarch64-unknown-linux-gnu", "-O2", "-ffreestanding",
        "-fPIC", "-mgeneral-regs-only", "-fno-builtin", "-fno-unroll-loops",
        "-fno-stack-protector", "-fno-ident", "-fno-unwind-tables",
        "-fno-asynchronous-unwind-tables", "-fno-addrsig", "-Wall", "-Wextra", "-Werror",
        "-c", str(source), "-o", str(obj), timeout=30)
    run(ROOT, *ld, "-m", "aarch64linux", "-shared", "--build-id=none", "--hash-style=sysv",
        "--no-relax", "-z", "noexecstack", "-z", "relro", "-z", "now", "-soname", elf.name,
        str(obj), "-o", str(elf), timeout=30)
    raw = elf.read_bytes()
    require(raw[:7] == b"\x7fELF\x02\x01\x01" and struct.unpack_from("<HH", raw, 16) == (3, 183),
            "expected real owned ARM64 ELF64 DSO")
    dis = run(ROOT, objdump, "--disassemble", "--no-show-raw-insn", str(elf), timeout=30)
    observed = {name: len(re.findall(rf"^\s*[0-9a-f]+:\s+bl?\s+[^\n]*<{name}@plt>\s*$",
                                    dis, re.M)) for name in CALLS}
    reloc = run(ROOT, objdump, "--dynamic-reloc", str(elf), timeout=30)
    reloc_names = re.findall(r"^\s*[0-9a-f]+\s+R_AARCH64_JUMP_SLOT\s+(\w+)\s*$", reloc, re.M)
    require(observed == CALLS and set(reloc_names) == set(CALLS)
            and not re.search(r"^\s*[0-9a-f]+:\s+svc\s", dis, re.M),
            "expected only the real VFS Bionic PLT paths, no direct guest SVC")
    call = re.search(r"^\s*[0-9a-f]+:\s+bl\s+[^\n]*<syscall@plt>\s*$", dis, re.M)
    require(call is not None and re.search(r"\bmov\s+[wx]0,\s*#(?:0x17|23)\b",
                                           dis[max(0, call.start()-640):call.start()]),
            "Bionic syscall PLT did not receive literal AArch64 SYS_DUP")
    built = {"clang": run(ROOT, clang, "--version", timeout=30).splitlines()[0],
             "lld": run(ROOT, *ld, "--version", timeout=30).splitlines()[0],
             "elf_bytes": len(raw), "elf_sha256": sha(raw), "plt_callsites": observed,
             "source_text_sha256": sha(source.read_text(encoding="utf-8").encode("utf-8")),
             "dup_form": "existing Bionic syscall(23) PLT, not a libc dup import"}
    print("OWNED_VFS_BUILD " + json.dumps(built, sort_keys=True))
    return elf, built


def witness(tree, pin, elf, digest, label):
    require(sha(elf.read_bytes()) == digest, "same owned ELF changed")
    print(f"VFS_WITNESS_START {label}", flush=True)
    p = subprocess.run(
        ("cargo", pin, "test", "--offline", "--locked", "--release", "--lib",
         TEST, "--", "--ignored", "--exact", "--nocapture"),
        cwd=tree, env=dict(os.environ, A64_OWNED_VFS_ELF=str(elf)), timeout=500,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8")
    print(p.stdout, end="")
    require(p.returncode == 0, f"{label}: actual owned VFS guest failed")
    rows = [json.loads(line.removeprefix(PREFIX)) for line in p.stdout.splitlines()
            if line.startswith(PREFIX)]
    require(len(rows) == 1 and sha(elf.read_bytes()) == digest, "exact VFS witness absent or ELF changed")
    return rows[0]


def baseline_witness(before, pin, elf, digest):
    require(git(before, "rev-parse", "HEAD") == BASE and not git(before, "status", "--porcelain"),
            "need clean exact baseline")
    source = before / SRC
    orig = source.read_bytes()
    fixture = before / TEST_PATH
    require(not fixture.parent.exists(), "baseline already includes this observer directory")
    fixture.parent.mkdir()
    try:
        fixture.write_bytes((ROOT / TEST_PATH).read_bytes())
        source.write_bytes(orig + SUFFIX.encode("utf-8"))
        require(source.read_bytes()[:-len(SUFFIX)] == orig, "baseline production bytes changed")
        return witness(before, pin, elf, digest, "baseline")
    finally:
        source.write_bytes(orig)
        fixture.unlink(missing_ok=True)
        fixture.parent.rmdir()
        require(not git(before, "status", "--porcelain"), "baseline not restored")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--baseline", required=True, type=Path)
    p.add_argument("--triple", required=True, choices=("x86_64-pc-windows-msvc", "x86_64-unknown-linux-gnu"))
    p.add_argument("--out", required=True, type=Path)
    a = p.parse_args()
    windows = a.triple.endswith("-msvc")
    require(platform.system() == ("Windows" if windows else "Linux"), "wrong host")
    pin = f"+1.100.1-{a.triple}"
    require(f"host: {a.triple}" in run(ROOT, "rustc", pin, "-Vv").splitlines(), "wrong Rust host")
    head = git(ROOT, "rev-parse", "HEAD")
    require(head != BASE and git(ROOT, "merge-base", BASE, head) == BASE
            and not git(ROOT, "status", "--porcelain", "--untracked-files=no"),
            "expected clean test-only descendant")
    changed_src = git(ROOT, "diff", "--name-only", BASE, head, "--", "src").splitlines()
    original = git(ROOT, "show", f"{BASE}:{SRC}")
    require(changed_src == [SRC] and (ROOT / SRC).read_text(encoding="utf-8").strip() ==
            f"{original}\n{SUFFIX.rstrip()}",
            "only the cfg-test observer may be added")

    with tempfile.TemporaryDirectory(prefix="owned-vfs-") as folder:
        elf, compiled = build(Path(folder), pin, a.triple)
        before = baseline_witness(a.baseline.resolve(), pin, elf, compiled["elf_sha256"])
        after = witness(ROOT, pin, elf, compiled["elf_sha256"], "candidate")
        require(before == after, "same ELF and unchanged VFS produced different observations")
        require(after["read_bytes"] == ["abc", "ab", "de", "cde", "ghij", "", "", "abcd"]
                and after["scalars_after_fds"] == SCALARS and after["separate_open_descriptions"]
                and after["dup_survives_original_close"] and after["sentinels_preserved"]
                and after["open_descriptions_cleaned"] and after["identical_second_round"]
                and not after["libc_dup_available"] and after["uses_sys_dup_plt"],
                "VFS cursor/reopen/EOF contract differed")
        for i, n, f, t in after["backend_per_round"]:
            require(t == sum(CALLS.values()) and (0 < n and f < i if windows else n == 0 and f == i),
                    "wrong native/interpreter counter scope")
        a.out.parent.mkdir(parents=True, exist_ok=True)
        with a.out.open("x", encoding="utf-8") as f:
            json.dump({"baseline": BASE, "candidate": head, "host": a.triple, "elf": compiled,
                       "before": before, "after": after, "runtime_changed": False}, f, indent=2)
            f.write("\n")


if __name__ == "__main__":
    main()
