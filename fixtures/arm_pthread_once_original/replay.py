"""Replay the Byte-identical original Wave48 caller with exact Wave49 and Wave50."""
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
ORIGINAL = "08e55e04316b1a9050a02769741eca762995161d"
ORIGINAL_PATH = "fixtures/arm_pthread_once/caller.c"
SOURCE_BLOB = "659fe887bb04491d71e6ea6e9f6457740b256aaf"
SOURCE_SHA = "0df45db9016803c8f04d68eb6b3a0af4b29c7b0684ad68f7e4fcffd5c014a526"
OBSERVER = "fixtures/arm_pthread_once/owned_once.rs"
OBSERVER_BLOB = "279c49234e9d1a29e7b1ea1b4b0cfdca459b9921"
BEFORE = "6521c2195c1272b52896a8e3f7d2b05f69d07aff"
AFTER = "5fa4b1687233a15cd5a7839fc38bfdcadf101444"
BAD_PC = 0x10010904
BAD_WORD = 0x8B294D14
PREFIX = "OWNED_ONCE_PROOF "
TEST = ("bionic_jni_bridge::owned_once::"
        "owned_clang_pthread_once_shares_tokens_and_retries_budget_failure")
TSD = runpy.run_path(str(HERE.parent / "arm_pthread_tsd" / "probe.py"))
llvm, require, git, sha, run = (TSD[k] for k in ("llvm", "require", "git", "sha", "run"))


def blob(cwd, spec):
    return subprocess.check_output(("git", "cat-file", "blob", spec), cwd=cwd, timeout=30)


def build_once(work, expected_version):
    clang, lld, objdump = (llvm(name) for name in ("clang", "ld.lld", "llvm-objdump"))
    require(clang and lld and objdump, "the official pinned Clang/LLD/objdump must be preinstalled")
    versions = [run(ROOT, tool, "--version", timeout=30) for tool in (clang, lld, objdump)]
    require(all(re.search(rf"\b{re.escape(expected_version)}\b", v) for v in versions),
            f"LLVM tools do not match historical pin {expected_version}")
    canonical = blob(ROOT, f"{ORIGINAL}:{ORIGINAL_PATH}")
    require(git(ROOT, "rev-parse", f"{ORIGINAL}:{ORIGINAL_PATH}") == SOURCE_BLOB
            and git(ROOT, "rev-parse", "HEAD:fixtures/arm_pthread_once_original/caller.c") == SOURCE_BLOB
            and blob(ROOT, "HEAD:fixtures/arm_pthread_once_original/caller.c") == canonical
            and sha(canonical) == SOURCE_SHA, "original and replay source must be byte-identical")
    src, obj, elf = (work / name for name in ("caller.c", "caller.o", "libowned_once.so"))
    src.write_bytes(canonical)
    run(ROOT, clang, "--target=aarch64-unknown-linux-gnu", "-O2", "-ffreestanding",
        "-fPIC", "-mgeneral-regs-only", "-fno-builtin", "-fno-unroll-loops",
        "-fno-stack-protector", "-fno-ident", "-fno-unwind-tables",
        "-fno-asynchronous-unwind-tables", "-fno-addrsig", "-Wall", "-Wextra", "-Werror",
        "-c", str(src), "-o", str(obj), timeout=30)
    run(ROOT, lld, "-m", "aarch64linux", "-shared", "--build-id=none", "--hash-style=sysv",
        "--no-relax", "-z", "noexecstack", "-z", "relro", "-z", "now", "-soname", elf.name,
        str(obj), "-o", str(elf), timeout=30)
    raw = elf.read_bytes()
    require(raw[:7] == b"\x7fELF\x02\x01\x01" and struct.unpack_from("<HH", raw, 16) == (3, 183),
            "not the intended owned AArch64 DSO")
    offset = struct.unpack_from("<Q", raw, 32)[0]
    size, count = struct.unpack_from("<HH", raw, 54)
    require(size == 56 and 0 < count <= 32 and offset + size * count <= len(raw)
            and all(struct.unpack_from("<I", raw, offset + size * i)[0] != 7 for i in range(count)),
            "original witness should not contain ELF PT_TLS")
    dis = run(ROOT, objdump, "--disassemble", str(elf), timeout=30)
    sites = re.findall(r"^\s*([0-9a-f]+):\s+(?:8b294d14|14 4d 29 8b)\s+add\s+x20,\s*x8,\s*w9,\s*uxtw #(?:0x)?3\s*$",
                       dis, re.M | re.I)
    require(f"{BAD_PC - 0x10000000:x}" in [s.lower().lstrip("0") for s in sites],
            "pinned compiler did not reproduce the original UXTW site")
    imports = {n: len(re.findall(rf"^\s*[0-9a-f]+:\s+[^\n]*\s+bl?\s+[^\n]*<{n}@plt>\s*$",
                                 dis, re.M)) for n in ("pthread_once", "pthread_create", "pthread_join", "pthread_self")}
    require(all(imports.values()), "not genuine normal pthread PLT calls")
    built = {"clang": versions[0].splitlines()[0], "lld": versions[1].splitlines()[0],
             "objdump_version": expected_version, "source_commit": ORIGINAL,
             "source_sha256": sha(canonical), "source_blob": SOURCE_BLOB,
             "elf_bytes": len(raw), "elf_sha256": sha(raw), "pt_tls": False,
             "original_word": f"0x{BAD_WORD:08x}", "original_guest_pc": f"0x{BAD_PC:x}",
             "linked_pthread_sites": imports}
    print("ORIGINAL_ONCE_BUILD " + json.dumps(built, sort_keys=True))
    return elf, built


def witness(cwd, pin, elf, digest):
    require(sha(elf.read_bytes()) == digest, "same owned ELF changed before execution")
    result = subprocess.run(
        ("cargo", pin, "test", "--offline", "--locked", "--release", "--lib",
         TEST, "--", "--ignored", "--exact", "--nocapture"), cwd=cwd, timeout=550,
        env=dict(os.environ, A64_OWNED_ONCE_ELF=str(elf)),
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8")
    print(result.stdout, end="")
    require(sha(elf.read_bytes()) == digest, "same owned ELF changed after execution")
    rows = [json.loads(line.removeprefix(PREFIX)) for line in result.stdout.splitlines()
            if line.startswith(PREFIX)]
    stops = [[int(pc), int(word)] for pc, word in re.findall(
        r"Machine\(Decode \{ pc: (\d+), error: Unsupported\((\d+)\) \}\)", result.stdout)]
    return {"returncode": result.returncode, "decode_stops": stops, "proofs": rows}


def pinned_runtime(tree, expected):
    actual = git(tree, "rev-parse", "HEAD")
    require(actual == expected and not git(tree, "status", "--porcelain", "--untracked-files=no")
            and git(tree, "rev-parse", f"HEAD:{OBSERVER}") == OBSERVER_BLOB,
            "need clean exact runtime and original unchanged witness")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--before", required=True, type=Path)
    p.add_argument("--after", required=True, type=Path)
    p.add_argument("--triple", required=True, choices=("x86_64-pc-windows-msvc", "x86_64-unknown-linux-gnu"))
    p.add_argument("--out", required=True, type=Path)
    a = p.parse_args()
    windows = a.triple.endswith("-msvc")
    require(platform.system() == ("Windows" if windows else "Linux"), "wrong host")
    pin = f"+1.100.1-{a.triple}"
    require(f"host: {a.triple}" in run(ROOT, "rustc", pin, "-Vv").splitlines(), "wrong Rust host")
    before, after = a.before.resolve(), a.after.resolve()
    require(len({ROOT, before, after}) == 3, "driver and runtime checkouts must all be separate")
    pinned_runtime(before, BEFORE)
    pinned_runtime(after, AFTER)
    require(not git(ROOT, "diff", "--name-only", AFTER, "HEAD", "--", "src", "tests"),
            "test-only driver must not modify reviewed runtime or tests")

    with tempfile.TemporaryDirectory(prefix="owned-original-once-") as folder:
        elf, built = build_once(Path(folder), "20.1.8" if windows else "18.1.3")
        earlier = witness(before, pin, elf, built["elf_sha256"])
        later = witness(after, pin, elf, built["elf_sha256"])
        a.out.parent.mkdir(parents=True, exist_ok=True)
        with a.out.open("x", encoding="utf-8") as f:
            json.dump({"driver": git(ROOT, "rev-parse", "HEAD"), "host": a.triple,
                       "baseline": BEFORE, "candidate": AFTER, "original_elf": built,
                       "before": earlier, "after": later}, f, indent=2)
            f.write("\n")
        require(earlier["returncode"] == 101 and earlier["decode_stops"] == [[BAD_PC, BAD_WORD]]
                and not earlier["proofs"], "baseline did not reproduce the exact historical stop")
        require(later["returncode"] == 0 and not later["decode_stops"] and len(later["proofs"]) == 1,
                "candidate did not complete the unchanged owned runtime witness; see saved result")
        row = later["proofs"][0]
        require(row["distinct_story_tids"] == 4 and row["init_counts"] == [1, 1]
                and row["retry_before"] == [0, 1, 0x9abc, 0]
                and row["retry_after"] == [2, 2, 0x9abc, 0xdef0]
                and row["abort_resources_restored"] and row["fresh_bridge"],
                "original runtime sequence differed from the independent once/retry oracle")
        require((row["native_entries"] > 0 and row["interpreter_steps"] < row["retired"])
                if windows else (row["native_entries"] == 0 and row["interpreter_steps"] == row["retired"]),
                "unexpected backend path")
        control_dir = Path(folder) / "independent-tsd"
        control_dir.mkdir()
        control_elf, control_build = TSD["build"](control_dir, pin, a.triple)
        tsd = TSD["witness"](after, pin, control_elf, control_build["elf_sha256"], True)
        require(tsd["distinct_tids"] == 6 and tsd["initial_markers"] == [0] * 8
                and tsd["restored_markers"] == [1, 3, 1, 1, 1]
                and tsd["after_budget_marker"] == 1,
                "original-ELF replay passed but independent key TSD control differed")
        control_path = a.out.with_name("independent-tsd.json")
        with control_path.open("x", encoding="utf-8") as f:
            json.dump({"candidate": AFTER, "host": a.triple, "elf": control_build, "tsd": tsd},
                      f, indent=2)
            f.write("\n")
        pinned_runtime(before, BEFORE)
        pinned_runtime(after, AFTER)


if __name__ == "__main__":
    main()
