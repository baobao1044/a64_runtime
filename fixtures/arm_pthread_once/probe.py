"""Compile and observe owned cooperative pthread_once and a separate TSD control."""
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
BASE = "19439ed734c7429c02d15181d5d2e66e69fb1c40"
PREFIX = "OWNED_ONCE_PROOF "
TEST = ("bionic_jni_bridge::owned_once::"
        "owned_clang_pthread_once_shares_tokens_and_retries_budget_failure")
TSD = runpy.run_path(str(HERE.parent / "arm_pthread_tsd" / "probe.py"))
llvm, require, git, sha, run = (TSD[name] for name in ("llvm", "require", "git", "sha", "run"))


def compile_guest(work, pin, triple):
    clang, objdump = llvm("clang"), llvm("llvm-objdump")
    require(clang and objdump, "official Clang and llvm-objdump with ARM64 support required")
    if lld := llvm("ld.lld"):
        ld = (lld,)
    else:
        sysroot = Path(run(ROOT, "rustc", pin, "--print", "sysroot").strip())
        rust_lld = sysroot / "lib" / "rustlib" / triple / "bin" / (
            "rust-lld.exe" if triple.endswith("-msvc") else "rust-lld")
        require(rust_lld.is_file(), "official LLD or pinned rust-lld required")
        ld = (str(rust_lld), "-flavor", "gnu")
    source = HERE / "caller.c"
    obj, elf = work / "caller.o", work / "libowned_once.so"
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
            "expected genuine AArch64 ELF64 little-endian DSO")
    offset = struct.unpack_from("<Q", raw, 32)[0]
    size, count = struct.unpack_from("<HH", raw, 54)
    require(size == 56 and 0 < count <= 32 and offset + size * count <= len(raw),
            "unexpected owned program headers")
    require(all(struct.unpack_from("<I", raw, offset + size * i)[0] != 7 for i in range(count)),
            "once fixture must not depend on ELF PT_TLS")
    dis = run(ROOT, objdump, "--disassemble", "--no-show-raw-insn", str(elf), timeout=30)
    counts = {name: len(re.findall(rf"^\s*[0-9a-f]+:\s+bl?\s+[^\n]*<{name}@plt>\s*$",
                                  dis, re.M))
              for name in ("pthread_once", "pthread_create", "pthread_join", "pthread_self")}
    require(all(counts.values()) and counts["pthread_once"] >= 6, "missing real pthread PLT calls")
    return elf, {"clang": run(ROOT, clang, "--version", timeout=30).splitlines()[0],
                 "lld": run(ROOT, *ld, "--version", timeout=30).splitlines()[0],
                 "elf_bytes": len(raw), "elf_sha256": sha(raw),
                 "source_sha256": sha(source.read_bytes()), "linked_import_sites": counts,
                 "pt_tls": False}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--triple", required=True, choices=("x86_64-pc-windows-msvc", "x86_64-unknown-linux-gnu"))
    p.add_argument("--out", required=True, type=Path)
    a = p.parse_args()
    windows = a.triple.endswith("-msvc")
    require(platform.system() == ("Windows" if windows else "Linux"), "wrong host OS")
    pin = f"+1.100.1-{a.triple}"
    require(f"host: {a.triple}" in run(ROOT, "rustc", pin, "-Vv").splitlines(), "wrong compiler host")
    head = git(ROOT, "rev-parse", "HEAD")
    require(head != BASE and git(ROOT, "merge-base", BASE, head) == BASE
            and not git(ROOT, "status", "--porcelain", "--untracked-files=no"),
            "expected clean descendant of the reviewed public baseline")
    changed_src = git(ROOT, "diff", "--name-only", BASE, head, "--", "src").splitlines()
    require(changed_src == ["src/bionic_jni_bridge.rs"], "unexpected runtime changes")
    original = git(ROOT, "show", f"{BASE}:src/bionic_jni_bridge.rs")
    suffix = '#[cfg(test)]\n#[path = "../fixtures/arm_pthread_once/owned_once.rs"]\nmod owned_once;'
    actual = (ROOT / changed_src[0]).read_text(encoding="utf-8").strip()
    require(actual == f"{original}\n\n{suffix}", "only the cfg-test observer may be added")
    with tempfile.TemporaryDirectory(prefix="owned-pthread-once-") as folder:
        work = Path(folder)
        elf, compiler = compile_guest(work, pin, a.triple)
        observed = subprocess.run(
            ("cargo", pin, "test", "--offline", "--locked", "--release", "--lib",
             TEST, "--", "--ignored", "--exact", "--nocapture"),
            cwd=ROOT, env=dict(os.environ, A64_OWNED_ONCE_ELF=str(elf)), timeout=500,
            stdout=subprocess.PIPE, text=True, encoding="utf-8")
        print(observed.stdout, end="")
        require(observed.returncode == 0, "owned pthread_once invocation failed")
        rows = [json.loads(s.removeprefix(PREFIX)) for s in observed.stdout.splitlines()
                if s.startswith(PREFIX)]
        require(len(rows) == 1 and sha(elf.read_bytes()) == compiler["elf_sha256"],
                "missing once proof or ELF changed during execution")
        row = rows[0]
        require(row["distinct_story_tids"] == 4 and row["init_counts"] == [1, 1]
                and row["retry_before"] == [0, 1, 0x9abc, 0]
                and row["retry_after"] == [2, 2, 0x9abc, 0xdef0]
                and row["recursion_errno"] == 35 and row["null_errnos"] == [22, 22]
                and row["abort_resources_restored"] and row["fresh_bridge"], "wrong once result")
        td = work / "tsd"
        td.mkdir()
        tsd_elf, tsd_compiler = TSD["build"](td, pin, a.triple)
        tsd = TSD["witness"](ROOT, pin, tsd_elf, tsd_compiler["elf_sha256"], True)
        for witness in (row, tsd):
            i, n, f = (witness[k] for k in ("retired", "native_entries", "interpreter_steps"))
            require(n > 0 and f < i if windows else n == 0 and f == i, "wrong backend counters")
        proof = {"baseline": BASE, "tested_commit": head, "host": a.triple,
                 "runtime_changed": False, "synchronous_only": True,
                 "once_elf": compiler, "once": row, "tsd_elf": tsd_compiler, "tsd": tsd}
        a.out.parent.mkdir(parents=True, exist_ok=True)
        with a.out.open("x", encoding="utf-8") as f:
            json.dump(proof, f, indent=2)
            f.write("\n")


if __name__ == "__main__":
    main()
