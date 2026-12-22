"""Prove an actual named dup PLT relocation on immutable Wave53 and the scoped candidate."""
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
BASE = "9f43feb994c67527c2cf25fbdc85be54a8db6956"
PREFIX = "OWNED_DUP_PROOF "
TEST = "bionic_jni_bridge::owned_dup::owned_clang_direct_dup_preserves_description_and_libc_errno"
SRC = "src/bionic_jni_bridge.rs"
TEST_PATH = "fixtures/arm_owned_dup/owned_dup.rs"
SUFFIX = '\n#[cfg(test)]\n#[path = "../fixtures/arm_owned_dup/owned_dup.rs"]\nmod owned_dup;\n'
TSD = runpy.run_path(str(HERE.parent / "arm_pthread_tsd" / "probe.py"))
llvm, require, git, sha, run = (TSD[k] for k in ("llvm", "require", "git", "sha", "run"))
CALLS = {"open": 3, "read": 8, "dup": 3, "lseek": 8, "close": 4, "fcntl": 2, "__errno": 2}
SCALARS = [3, 2, 3, 2, 5, 6, 6, 3, 0, 4, 10, 0, 0, 5, 0, 0, 0, 4, 4, 0]
# Measured against immutable Wave53 in baseline run 50991236782.
PINNED_ELF_SHA = {
    "x86_64-pc-windows-msvc": "6b066765d3f95eb352ae8081c738028dd46bab5d00ffe5a68cb3e86252827fb6",
    "x86_64-unknown-linux-gnu": "ce9a5a21ce4be8c57cc9e2135a3a33d0071cc521372011c783cbfd71f818a229",
}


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
    source, obj, elf = HERE / "caller.c", work / "caller.o", work / "libowned_direct_dup.so"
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
            "expected real direct dup/fcntl/errno PLT paths without syscall/SVC")
    built = {"clang": run(ROOT, clang, "--version", timeout=30).splitlines()[0],
             "lld": run(ROOT, *ld, "--version", timeout=30).splitlines()[0],
             "elf_bytes": len(raw), "elf_sha256": sha(raw), "plt_callsites": observed,
             "source_text_sha256": sha(source.read_text(encoding="utf-8").encode("utf-8")),
             "dup_form": "named dup@plt with R_AARCH64_JUMP_SLOT; no syscall import"}
    print("OWNED_DUP_BUILD " + json.dumps(built, sort_keys=True))
    return elf, built


def witness(tree, pin, elf, digest, label, mode):
    require(sha(elf.read_bytes()) == digest, "same owned ELF changed")
    print(f"DUP_WITNESS_START {label}", flush=True)
    p = subprocess.run(
        ("cargo", pin, "test", "--offline", "--locked", "--release", "--lib",
         TEST, "--", "--ignored", "--exact", "--nocapture"),
        cwd=tree, env=dict(os.environ, A64_OWNED_DUP_ELF=str(elf), A64_OWNED_DUP_MODE=mode), timeout=500,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8")
    print(p.stdout, end="")
    require(p.returncode == 0, f"{label}: actual owned dup witness failed")
    rows = [json.loads(line.removeprefix(PREFIX)) for line in p.stdout.splitlines()
            if line.startswith(PREFIX)]
    require(len(rows) == 1 and sha(elf.read_bytes()) == digest, "exact dup witness absent or ELF changed")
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
        return witness(before, pin, elf, digest, "baseline", "absent")
    finally:
        source.write_bytes(orig)
        fixture.unlink(missing_ok=True)
        fixture.parent.rmdir()
        require(not git(before, "status", "--porcelain"), "baseline not restored")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--baseline", required=True, type=Path)
    p.add_argument("--triple", required=True, choices=("x86_64-pc-windows-msvc", "x86_64-unknown-linux-gnu"))
    p.add_argument("--expect", required=True, choices=("absent", "present"))
    p.add_argument("--out", required=True, type=Path)
    a = p.parse_args()
    windows = a.triple.endswith("-msvc")
    require(platform.system() == ("Windows" if windows else "Linux"), "wrong host")
    pin = f"+1.100.1-{a.triple}"
    require(f"host: {a.triple}" in run(ROOT, "rustc", pin, "-Vv").splitlines(), "wrong Rust host")
    head = git(ROOT, "rev-parse", "HEAD")
    require(head != BASE and git(ROOT, "merge-base", BASE, head) == BASE
            and not git(ROOT, "status", "--porcelain", "--untracked-files=no"),
            "expected clean descendant of exact public Wave53")
    changed_src = git(ROOT, "diff", "--name-only", BASE, head, "--", "src").splitlines()
    require(changed_src == [SRC], "unexpected production path changes")
    if a.expect == "absent":
        original = git(ROOT, "show", f"{BASE}:{SRC}")
        require((ROOT / SRC).read_text(encoding="utf-8").strip() == f"{original}\n{SUFFIX.rstrip()}",
                "baseline-only phase must not change production")

    with tempfile.TemporaryDirectory(prefix="owned-direct-dup-") as folder:
        checked = Path(folder)
        elf, compiled = build(checked, pin, a.triple)
        require(compiled["elf_sha256"] == PINNED_ELF_SHA[a.triple],
                "not the exact ELF already observed on the reviewed baseline")
        before = baseline_witness(a.baseline.resolve(), pin, elf, compiled["elf_sha256"])
        require(before == {"mode": "absent", "owner": "libowned_direct_dup.so",
                           "unresolved": "dup", "guest_executed": False},
                "baseline did not show the exact named-import blocker")
        proof = {"baseline": BASE, "driver": head, "host": a.triple,
                 "elf": compiled, "before": before}
        if a.expect == "present":
            after = witness(ROOT, pin, elf, compiled["elf_sha256"], "candidate", "present")
            require(after["mode"] == "present" and after["owner"] == "libowned_direct_dup.so"
                    and after["direct_name"] == "dup" and after["raw_invalid"] == -9
                    and after["read_bytes"] == ["abc", "ab", "de", "cde", "ghij", "", "", "abcd"]
                    and after["scalars_after_fds"] == SCALARS + [1, 0, -1, 9, -1, 9]
                    and after["no_leaks"] and after["seed_unchanged"] and after["eof_canaries_unchanged"],
                    "wrong direct libc dup or existing raw syscall behavior")
            require(after["guest_traps"] == sum(CALLS.values()), "wrong direct PLT trap count")
            i, n, f = after["retired"], after["native_entries"], after["interpreter_steps"]
            require((n > 0 and f < i) if windows else (n == 0 and f == i), "wrong native backend")
            routed = runpy.run_path(str(HERE.parent / "arm_owned_vfs" / "probe.py"))
            control = checked / "routed"
            control.mkdir()
            routed_elf, routed_build = routed["build"](control, pin, a.triple)
            routed_row = routed["witness"](ROOT, pin, routed_elf, routed_build["elf_sha256"],
                                          "retained syscall(23) control")
            require(routed_row["read_bytes"] == after["read_bytes"]
                    and routed_row["scalars_after_fds"] == SCALARS
                    and routed_row["dup_survives_original_close"] and routed_row["uses_sys_dup_plt"]
                    and routed_row["open_descriptions_cleaned"] and routed_row["identical_second_round"]
                    and routed_row["libc_dup_available"],
                    "existing SYS_DUP guest regression")
            proof.update({"after": after, "routed_elf": routed_build, "routed_control": routed_row})
        a.out.parent.mkdir(parents=True, exist_ok=True)
        with a.out.open("x", encoding="utf-8") as f:
            json.dump(proof, f, indent=2)
            f.write("\n")


if __name__ == "__main__":
    main()
