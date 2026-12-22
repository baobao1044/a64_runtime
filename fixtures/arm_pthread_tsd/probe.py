"""Compare genuine owned pthread TSD calls on exact public Wave44 and revision."""
import argparse
import hashlib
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
BASE = "1c0fd87a0bf639eec38c3ccd8b1413e39d389b32"
TEST = "bionic_jni_bridge::owned_tsd::owned_clang_guest_tsd_is_separate_from_elf_tls"
TOOLS = runpy.run_path(str(HERE.parent / "arm_egl_clear_color" / "probe.py"))
llvm, require = TOOLS["llvm"], TOOLS["require"]


def run(cwd, *cmd, env=None, timeout=500):
    return subprocess.check_output(cmd, cwd=cwd, env=env, text=True, encoding="utf-8",
                                   timeout=timeout)


def git(cwd, *args):
    return run(cwd, "git", *args, timeout=30).strip()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build(work, pin, triple):
    clang, objdump = llvm("clang"), llvm("llvm-objdump")
    require(clang and objdump, "official Clang and llvm-objdump with AArch64 support are required")
    if lld := llvm("ld.lld"):
        ld = (lld,)
    else:
        sysroot = Path(run(ROOT, "rustc", pin, "--print", "sysroot").strip())
        lld = sysroot / "lib" / "rustlib" / triple / "bin" / (
            "rust-lld.exe" if triple.endswith("-msvc") else "rust-lld")
        require(lld.is_file(), "official LLD or pinned rust-lld required")
        ld = (str(lld), "-flavor", "gnu")
    source = HERE / "caller.c"
    obj, elf = (work / name for name in ("caller.o", "libowned_tsd.so"))
    run(ROOT, clang, "--target=aarch64-unknown-linux-gnu", "-O2", "-ffreestanding",
        "-fPIC", "-mgeneral-regs-only", "-fno-builtin", "-fno-unroll-loops", "-fno-stack-protector", "-fno-ident",
        "-fno-unwind-tables", "-fno-asynchronous-unwind-tables", "-fno-addrsig",
        "-Wall", "-Wextra", "-Werror", "-c", str(source), "-o", str(obj), timeout=30)
    run(ROOT, *ld, "-m", "aarch64linux", "-shared", "--build-id=none", "--hash-style=sysv",
        "--no-relax", "-z", "noexecstack", "-z", "relro", "-z", "now", "-soname", elf.name,
        str(obj), "-o", str(elf), timeout=30)
    raw = elf.read_bytes()
    require(raw[:7] == b"\x7fELF\x02\x01\x01" and struct.unpack_from("<HH", raw, 16) == (3, 183),
            "expected a genuine little-endian AArch64 ELF64 DSO")
    offset = struct.unpack_from("<Q", raw, 32)[0]
    size, count = struct.unpack_from("<HH", raw, 54)
    require(size == 56 and 0 < count <= 32 and offset + size * count <= len(raw),
            "unexpected owned DSO program header table")
    require(all(struct.unpack_from("<I", raw, offset + size * i)[0] != 7 for i in range(count)),
            "TSD control must not contain ELF PT_TLS")
    dis = run(ROOT, objdump, "--disassemble", "--no-show-raw-insn", str(elf), timeout=30)
    import_counts = {}
    for name in ("pthread_key_create", "pthread_key_delete", "pthread_setspecific",
                 "pthread_getspecific", "pthread_self", "pthread_create", "pthread_join"):
        hits = re.findall(rf"^\s*[0-9a-f]+:\s+bl?\s+[^\n]*<{name}@plt>\s*$", dis, re.M)
        require(hits, f"no genuine AArch64 PLT call to {name}")
        import_counts[name] = len(hits)
    return elf, {"clang": run(ROOT, clang, "--version", timeout=30).splitlines()[0],
                 "lld": run(ROOT, *ld, "--version", timeout=30).splitlines()[0],
                 "elf_bytes": len(raw), "elf_sha256": sha(raw),
                 "source_sha256": sha(source.read_bytes()), "linked_import_sites": import_counts,
                 "pt_tls": False}


def witness(work, pin, elf, digest, isolated):
    require(sha(elf.read_bytes()) == digest, "owned compiled ELF changed")
    env = dict(os.environ, A64_OWNED_PTHREAD_TSD_ELF=str(elf))
    observed = subprocess.run(
        ("cargo", pin, "test", "--offline", "--locked", "--release", "--lib",
         TEST, "--", "--ignored", "--exact", "--nocapture"),
        cwd=work, env=env, text=True, encoding="utf-8", stdout=subprocess.PIPE, timeout=500)
    output = observed.stdout
    print(output, end="")
    require(observed.returncode == 0, "owned integer-only guest TSD witness failed")
    tag = "OWNED_TSD_PROOF "
    rows = [json.loads(line[len(tag):]) for line in output.splitlines() if line.startswith(tag)]
    require(len(rows) == 1 and rows[0]["isolated"] == isolated, "missing exact scope proof")
    require(sha(elf.read_bytes()) == digest, "owned compiled ELF changed after execution")
    return rows[0]


def baseline_witness(work, pin, elf, digest):
    require(git(work, "rev-parse", "HEAD") == BASE and not git(work, "status", "--porcelain"),
            "baseline must be a separate clean exact public checkout")
    source = work / "src" / "bionic_jni_bridge.rs"
    original = source.read_bytes()
    observer = work / "src" / "wave47_observer.rs"
    template = (HERE / "owned_tsd.rs").read_text(encoding="utf-8")
    old = "const EXPECT_ISOLATED: bool = true;"
    require(template.count(old) == 1, "baseline fixture selector changed")
    try:
        observer.write_text(template.replace(old, "const EXPECT_ISOLATED: bool = false;"), encoding="utf-8")
        suffix = b'\n#[cfg(test)]\n#[path = "wave47_observer.rs"]\nmod owned_tsd;\n'
        source.write_bytes(original + suffix)
        require(source.read_bytes()[:-len(suffix)] == original, "only the cfg-test observer may be added")
        return witness(work, pin, elf, digest, False)
    finally:
        source.write_bytes(original)
        observer.unlink(missing_ok=True)
        require(not git(work, "status", "--porcelain"), "baseline not restored")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--baseline", required=True, type=Path)
    p.add_argument("--triple", required=True, choices=("x86_64-pc-windows-msvc", "x86_64-unknown-linux-gnu"))
    p.add_argument("--out", required=True, type=Path)
    a = p.parse_args()
    windows = a.triple.endswith("-msvc")
    require(platform.system() == ("Windows" if windows else "Linux"), "wrong runner OS")
    pin = f"+1.100.1-{a.triple}"
    require(f"host: {a.triple}" in run(ROOT, "rustc", pin, "-Vv").splitlines(), "wrong compiler host")
    candidate = git(ROOT, "rev-parse", "HEAD")
    require(candidate != BASE and git(ROOT, "merge-base", BASE, candidate) == BASE
            and not git(ROOT, "status", "--porcelain"), "expected exact clean candidate")
    with tempfile.TemporaryDirectory(prefix="owned-pthread-tsd-") as folder:
        elf, compiled = build(Path(folder), pin, a.triple)
        before = baseline_witness(a.baseline.resolve(), pin, elf, compiled["elf_sha256"])
        after = witness(ROOT, pin, elf, compiled["elf_sha256"], True)
        require(before["initial_markers"] == [0, 1, 2, 3, 4, 5, 7, 0]
                and after["initial_markers"] == [0] * 8
                and after["restored_markers"] == [1, 3, 1, 1, 1]
                and before["after_budget_marker"] == 2 and after["after_budget_marker"] == 1,
                "real measured TSD difference missing")
        for row in (before, after):
            i, n, f = (row[key] for key in ("retired", "native_entries", "interpreter_steps"))
            require(n > 0 and f < i if windows else n == 0 and f == i, "wrong host backend receipt")
        a.out.parent.mkdir(parents=True, exist_ok=True)
        with a.out.open("x", encoding="utf-8") as stream:
            json.dump({"baseline": BASE, "candidate": candidate, "host": a.triple,
                       "synchronous_only": True, "same_owned_elf": compiled,
                       "before": before, "after": after}, stream, indent=2)
            stream.write("\n")
        print(f"Same owned AArch64 ELF: {compiled['elf_sha256']} ({compiled['elf_bytes']} bytes)")


if __name__ == "__main__":
    main()
