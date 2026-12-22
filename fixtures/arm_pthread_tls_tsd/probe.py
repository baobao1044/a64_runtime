"""Verify one owned Clang DSO uses live ELF TLS and key TSD in the same contexts."""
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
BASE = "2d38165fe0c4d50cf0cb706a3b30e91d05a3f36b"
PREFIX = "OWNED_COMBINED_PROOF "
TEST = ("bionic_jni_bridge::owned_combined::"
        "owned_clang_pt_tls_and_key_tsd_coexist_in_each_logical_pthread")
IMPORTS = ("pthread_create", "pthread_join", "pthread_self", "pthread_key_create",
           "pthread_key_delete", "pthread_getspecific", "pthread_setspecific")
TSD = runpy.run_path(str(HERE.parent / "arm_pthread_tsd" / "probe.py"))
llvm, require, git, sha, run = (TSD[k] for k in ("llvm", "require", "git", "sha", "run"))


def inspect_own_elf(raw):
    require(raw[:7] == b"\x7fELF\x02\x01\x01" and struct.unpack_from("<HH", raw, 16) == (3, 183),
            "not an owned little-endian ARM64 shared object")
    phoff, shoff = struct.unpack_from("<QQ", raw, 32)
    phsize, phnum, shsize, shnum, shstr = struct.unpack_from("<HHHHH", raw, 54)
    require(phsize == 56 and 0 < phnum <= 32 and phoff + phsize * phnum <= len(raw),
            "unexpected ARM64 program headers")
    tls = [p for i in range(phnum)
           if (p := struct.unpack_from("<IIQQQQQQ", raw, phoff + i * phsize))[0] == 7]
    require(len(tls) == 1, "expected one real PT_TLS")
    _, flags, offset, address, _, filesz, memsz, align = tls[0]
    require((flags, filesz, memsz, align) == (4, 8, 24, 32)
            and address % align == 0 and offset + filesz <= len(raw)
            and raw[offset:offset + filesz] == b"A" + bytes(7),
            "owned PT_TLS bytes/zero-tail/alignment do not match compiled access")
    require(shsize == 64 and 0 < shstr < shnum <= 64 and shoff + shsize * shnum <= len(raw),
            "unexpected owned section headers")
    sh = [struct.unpack_from("<IIQQQQIIQQ", raw, shoff + i * shsize) for i in range(shnum)]
    names_off, names_size = sh[shstr][4:6]
    require(names_off + names_size <= len(raw), "expected bounded owned section names")
    names = raw[names_off:names_off + names_size]
    by_name = {names[s[0]:].split(b"\0", 1)[0]: s
               for s in sh}
    td = by_name.get(b".tdata")
    tb = by_name.get(b".tbss")
    require(td and tb and (td[1], td[2], td[3], td[4], td[5]) == (1, 0x403, address, offset, 8)
            and (tb[1], tb[2], tb[3], tb[5]) == (8, 0x403, address + 16, 8),
            "compiled .tdata PROGBITS/.tbss NOBITS layout mismatch")
    return {"p_filesz": filesz, "p_memsz": memsz, "p_align": align,
            "tdata_offset_from_tp": 32, "tbss_offset_from_tp": 48,
            "tdata_initial": 65, "tbss_initial": 0}


def build(work, pin, triple):
    clang, objdump = llvm("clang"), llvm("llvm-objdump")
    require(clang and objdump, "official Clang and LLVM objdump required")
    if lld := llvm("ld.lld"):
        ld = (lld,)
    else:
        sysroot = Path(run(ROOT, "rustc", pin, "--print", "sysroot").strip())
        subpath = "rust-lld.exe" if triple.endswith("-msvc") else "rust-lld"
        lld = sysroot / "lib" / "rustlib" / triple / "bin" / subpath
        require(lld.is_file(), "official LLD or pinned rust-lld required")
        ld = (str(lld), "-flavor", "gnu")
    source = HERE / "caller.c"
    obj, elf = work / "caller.o", work / "libowned_tls_tsd.so"
    run(ROOT, clang, "--target=aarch64-unknown-linux-gnu", "-O2", "-ffreestanding",
        "-fPIC", "-mgeneral-regs-only", "-fno-builtin", "-fno-unroll-loops",
        "-fno-stack-protector", "-fno-ident", "-fno-unwind-tables",
        "-fno-asynchronous-unwind-tables", "-fno-addrsig", "-Wall", "-Wextra", "-Werror",
        "-c", str(source), "-o", str(obj), timeout=30)
    run(ROOT, *ld, "-m", "aarch64linux", "-shared", "--build-id=none", "--hash-style=sysv",
        "--no-relax", "-z", "noexecstack", "-z", "relro", "-z", "now", "-soname", elf.name,
        str(obj), "-o", str(elf), timeout=30)
    raw = elf.read_bytes()
    tls = inspect_own_elf(raw)
    dis = run(ROOT, objdump, "--disassemble", "--no-show-raw-insn", str(elf), timeout=30)
    count = {name: len(re.findall(rf"^\s*[0-9a-f]+:\s+bl?\s+[^\n]*<{name}@plt>\s*$",
                                 dis, re.M)) for name in IMPORTS}
    rel = run(ROOT, objdump, "--dynamic-reloc", str(elf), timeout=30)
    rel_names = re.findall(r"^\s*[0-9a-f]+\s+R_AARCH64_JUMP_SLOT\s+(pthread_\w+)\s*$", rel, re.M)
    require(all(count.values()) and set(rel_names) == set(IMPORTS)
            and "TPIDR_EL0" in dis.upper(), "missing real architecture TP/normal pthread PLT")
    built = {"clang": run(ROOT, clang, "--version", timeout=30).splitlines()[0],
             "lld": run(ROOT, *ld, "--version", timeout=30).splitlines()[0],
             "elf_bytes": len(raw), "elf_sha256": sha(raw),
             "source_text_sha256": sha(source.read_text(encoding="utf-8").encode("utf-8")),
             "pt_tls": tls, "plt_sites": count}
    print("OWNED_COMBINED_BUILD " + json.dumps(built, sort_keys=True))
    return elf, built


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--triple", required=True, choices=("x86_64-pc-windows-msvc", "x86_64-unknown-linux-gnu"))
    p.add_argument("--out", required=True, type=Path)
    a = p.parse_args()
    windows = a.triple.endswith("-msvc")
    require(platform.system() == ("Windows" if windows else "Linux"), "wrong host")
    pin = f"+1.100.1-{a.triple}"
    require(f"host: {a.triple}" in run(ROOT, "rustc", pin, "-Vv").splitlines(), "wrong compiler host")
    head = git(ROOT, "rev-parse", "HEAD")
    require(head != BASE and git(ROOT, "merge-base", BASE, head) == BASE
            and not git(ROOT, "status", "--porcelain", "--untracked-files=no"),
            "expected clean descendant of exact public base")
    src = "src/bionic_jni_bridge.rs"
    require(git(ROOT, "diff", "--name-only", BASE, head, "--", "src").splitlines() == [src],
            "unexpected runtime source files changed")
    old = git(ROOT, "show", f"{BASE}:{src}")
    extra = '#[cfg(test)]\n#[path = "../fixtures/arm_pthread_tls_tsd/owned_combined.rs"]\nmod owned_combined;'
    require((ROOT / src).read_text(encoding="utf-8").strip() == f"{old}\n\n{extra}",
            "expected only a cfg-test observer inclusion")
    with tempfile.TemporaryDirectory(prefix="owned-combined-tls-tsd-") as folder:
        work = Path(folder)
        elf, compiled = build(work, pin, a.triple)
        observed = subprocess.run(
            ("cargo", pin, "test", "--offline", "--locked", "--release", "--lib",
             TEST, "--", "--ignored", "--exact", "--nocapture"),
            cwd=ROOT, env=dict(os.environ, A64_OWNED_TLS_TSD_ELF=str(elf)), timeout=500,
            stdout=subprocess.PIPE, text=True, encoding="utf-8")
        print(observed.stdout, end="")
        require(observed.returncode == 0, "combined actual ARM64 guest witness failed")
        rows = [json.loads(s.removeprefix(PREFIX)) for s in observed.stdout.splitlines()
                if s.startswith(PREFIX)]
        require(len(rows) == 1 and sha(elf.read_bytes()) == compiled["elf_sha256"],
                "missing proof or compiled ELF changed")
        row = rows[0]
        require(row["distinct_tids"] == row["distinct_tps"] == 6
                and row["aborted"] == [[65, 0, 0], [85, 101, 5]]
                and row["recovered"] == [[81, 97, 1], [65, 0, 0], [86, 102, 6], [81, 97, 1]]
                and row["child_maps_reclaimed"] and row["aborted_join_esrch"]
                and row["tsd_key_cleaned"], "incorrect combined outcome")
        td = work / "tsd-control"
        td.mkdir()
        tsd_elf, tsd_built = TSD["build"](td, pin, a.triple)
        tsd = TSD["witness"](ROOT, pin, tsd_elf, tsd_built["elf_sha256"], True)
        require((row["story_native_entries"] > 0 and row["story_interpreter_steps"] < row["story_retired"])
                if windows else (row["story_native_entries"] == 0
                                 and row["story_interpreter_steps"] == row["story_retired"]),
                "incorrect backend accounting")
        proof = {"baseline": BASE, "tested_commit": head, "host": a.triple,
                 "runtime_changed": False, "synchronous_only": True,
                 "combined_elf": compiled, "combined": row,
                 "independent_tsd_control_elf": tsd_built, "independent_tsd_control": tsd}
        a.out.parent.mkdir(parents=True, exist_ok=True)
        with a.out.open("x", encoding="utf-8") as f:
            json.dump(proof, f, indent=2)
            f.write("\n")


if __name__ == "__main__":
    main()
