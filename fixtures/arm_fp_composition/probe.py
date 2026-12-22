"""Compile one owned math-to-pixel ELF and run exact separate ABI link modes."""
import argparse
from hashlib import sha256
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
BASE = "b3b5ccc9bae5687c8ff697095f83811ae1124c70"
BASE_TREE = "93fbc746bd3a0f52dc60e27f8073747992e6618e"
BASELINE_ELFS = {
    "x86_64-pc-windows-msvc": (3168, "abffaeb4f2adca131558026a481221d4e65e59e3b07b6c16f2f29418045d0a9d"),
    "x86_64-unknown-linux-gnu": (3176, "15fb7f4024b9d8be7cf8ea1050bf1e65f7c34932aede7893eeaa316812078711"),
}
TOOLS = runpy.run_path(str(HERE.parent / "arm_egl_clear_color" / "probe.py"))
run, llvm, require = (TOOLS[k] for k in ("run", "llvm", "require"))
TEST = "bionic_jni_bridge::owned_fp_composition_observer::real_owned_fp_pipeline_composes_exact_calls"


def git(path, *args):
    return subprocess.check_output(("git", "-C", str(path), *args), text=True,
                                   encoding="utf-8", timeout=30).strip()


def sha(path):
    return sha256(path.read_bytes()).hexdigest()


def compile_elf(work, pin, triple):
    clang, objdump = llvm("clang"), llvm("llvm-objdump")
    require(clang and objdump, "official Clang and LLVM objdump with AArch64 support required")
    if linker := llvm("ld.lld"):
        cmd = (linker,)
    else:
        sysroot = Path(run("rustc", pin, "--print", "sysroot").strip())
        linker = sysroot / "lib/rustlib" / triple / "bin" / (
            "rust-lld.exe" if triple.endswith("-msvc") else "rust-lld")
        require(linker.is_file(), "official LLD or pinned rust-lld required")
        cmd = (str(linker), "-flavor", "gnu")
    opts = ("--target=aarch64-unknown-linux-gnu", "-O2", "-ffreestanding", "-fPIC", "-fno-builtin",
            "-fno-stack-protector", "-fno-ident", "-fno-unwind-tables", "-fno-asynchronous-unwind-tables",
            "-fno-addrsig", "-Wall", "-Wextra", "-Werror")
    c = HERE / "caller.c"
    asm, obj, elf = (work / n for n in ("caller.s", "caller.o", "libowned_fp_pipeline.so"))
    run(clang, *opts, "-S", c, "-o", asm, timeout=45)
    lowered = asm.read_text(encoding="utf-8")
    block = re.search(r"^paint_one_frame:.*?^\.Lfunc_end[0-9]+:", lowered, re.M | re.S)
    require(block is not None, "missing actual Clang paint_one_frame lowering")
    ops = [re.sub(r"\s+", " ", line.split("//", 1)[0].strip())
           for line in block[0].splitlines()[1:-1] if re.match(r"^\s*\w+\s+", line)]
    calls = ("sinf", "fmodf", "glClearColor", "glClear", "glReadPixels", "glGetError")
    require([line.split()[1] for line in ops if re.match(r"^b[l]? \w+$", line)] == list(calls),
            "expected real libm/GLES calls in correct order in one function")
    s, f, g = (ops.index("bl " + name) for name in calls[:3])
    require("ldr s0, [x2]" in ops[:s] and
            not any(re.match(r"^\w+ [wx][0-3](?:,|$)", line) for line in ops[:g]),
            "compiler changed AAPCS FP inputs or clobbered W0-W3 sentinels")
    require(re.fullmatch(r"str s0, \[x[0-9]+, #20\]", ops[s + 1]) and
            len(ops[s + 1:f]) == 2 and re.fullmatch(r"ldr s1, \[x[0-9]+, #4\]", ops[f - 1]),
            "fmodf must consume the true S0 return and the separately loaded S1")
    require(re.fullmatch(r"str s0, \[x[0-9]+, #24\]", ops[f + 1]) and
            len(ops[f + 1:g]) == 4 and all(
                re.fullmatch(rf"ldr s{lane}, \[x[0-9]+, #{4 * (lane + 1)}\]", ops[f + 1 + lane])
                for lane in (1, 2, 3)), "glClearColor must consume the fmodf S0 return plus fresh S1-S3")
    run(clang, *opts, "-c", c, "-o", obj, timeout=45)
    run(*cmd, "-m", "aarch64linux", "-shared", "--build-id=none", "--hash-style=sysv",
        "--no-relax", "-z", "noexecstack", "-z", "relro", "-z", "now", "-soname", elf.name,
        obj, "-o", elf, timeout=45)
    raw = elf.read_bytes()
    require(raw[:7] == b"\x7fELF\x02\x01\x01" and struct.unpack_from("<HH", raw, 16) == (3, 183),
            "expected actual AArch64 ET_DYN")
    disasm = run(objdump, "--disassemble", "--no-show-raw-insn", str(elf), timeout=45)
    links = re.findall(r"^\s*[0-9a-f]+:\s+b[l]?\s+[^\n]*<([A-Za-z0-9]+)@plt>\s*$", disasm, re.M)
    require(links == [*calls, "glTexImage2D"], "expected all real PLT sites in one bounded owned ELF")
    return elf, {"clang": run(clang, "--version", timeout=30).splitlines()[0],
                 "lld": run(*cmd, "--version", timeout=30).splitlines()[0],
                 "objdump": run(objdump, "--version", timeout=30).splitlines()[0],
                 "source_sha256": sha(c), "elf_bytes": len(raw), "elf_sha256": sha(elf),
                 "plt_sites": links, "aarch64_lowering": ops}


def witness(root, elf, digest, pin, candidate, log):
    require(not git(root, "status", "--porcelain", "--untracked-files=no"), "unclean runtime checkout")
    source = root / "src/bionic_jni_bridge.rs"
    raw = source.read_bytes()
    attach = b'\n#[cfg(test)]\n#[path = "wave73_owned_fp_composition_observer.rs"]\nmod owned_fp_composition_observer;\n'
    unit = root / "src/wave73_owned_fp_composition_observer.rs"
    require(not unit.exists() and sha(elf) == digest, "overlay collision or ELF identity changed")
    observer = (HERE / "observer.rs").read_text(encoding="utf-8")
    if candidate:
        for old, new in {
            "const EXPECT_COMBINED: bool = false;": "const EXPECT_COMBINED: bool = true;",
            "link_with_aapcs64_gl_clear_color(&dsos).unwrap(); // chosen mode":
                "link_with_aapcs64_sinf_fmodf_and_gl_clear_color(&dsos).unwrap(); // chosen mode",
        }.items():
            require(observer.count(old) == 1, "observer change not exact")
            observer = observer.replace(old, new)
    try:
        unit.write_text(observer, encoding="utf-8")
        source.write_bytes(raw + attach)
        require(source.read_bytes()[:-len(attach)] == raw, "test overlay changed production implementation")
        cmd = ("cargo", pin, "test", "--offline", "--locked", "--release", "--lib", TEST,
               "--", "--exact", "--ignored", "--nocapture", "--color", "never")
        result = subprocess.run(cmd, cwd=root, env=dict(os.environ, A64_OWNED_FP_PIPELINE_ELF=str(elf)),
                                text=True, encoding="utf-8", stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                timeout=650)
        log.write_text(result.stdout, encoding="utf-8")
        if result.returncode != 0:
            print("\n".join(result.stdout.splitlines()[-35:]))
        require(result.returncode == 0 and "test result: ok. 1 passed; 0 failed" in result.stdout,
                "pipeline did not complete on the measured selector")
        def extract(tag):
            return [json.loads(line.removeprefix(tag)) for line in result.stdout.splitlines() if line.startswith(tag)]
        rows, scopes = extract("OWNED_FP_ROW "), extract("OWNED_FP_SCOPE ")
        require(len(rows) == 5 and len(scopes) == 1 and scopes[0]["combined"] == candidate,
                "unexpected observed mode/scopes")
        require(all(row["plt_traps"] == 6 and row["pixels"] == 4 and row["guards"]
                    for row in rows) and (scopes[0]["zero_budget_no_writes"]), "scope receipt incomplete")
        for row in rows:
            retired, native, interpreted = row["dbt"]
            require(retired > 6 and ((native > 0 and interpreted == 0) if platform.system() == "Windows"
                    else native == 0 and retired == interpreted), "host backends not measured independently")
        require(sha(elf) == digest, "ELF changed while measured")
        return {"rows": rows, "limits": scopes[0]}
    finally:
        source.write_bytes(raw)
        unit.unlink(missing_ok=True)
        require(not git(root, "status", "--porcelain", "--untracked-files=no"), "overlay not restored")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--baseline", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--triple", choices=("x86_64-pc-windows-msvc", "x86_64-unknown-linux-gnu"), required=True)
    ap.add_argument("--compare-current", action="store_true")
    args = ap.parse_args()
    baseline, out = args.baseline.resolve(), args.out.resolve()
    require(baseline != ROOT and baseline not in out.parents and ROOT not in out.parents,
            "use separate worktrees and an output directory outside both")
    require(git(baseline, "rev-parse", "HEAD") == BASE and git(baseline, "rev-parse", "HEAD^{tree}") == BASE_TREE,
            "expected exact public baseline")
    require(git(ROOT, "merge-base", BASE, "HEAD") == BASE, "driver must descend from exact Wave72")
    require(git(ROOT, "diff", "--name-only", BASE, "HEAD", "--", "src") ==
            ("src/bionic_jni_bridge.rs" if args.compare_current else ""), "unexpected production changes")
    pin = "+1.100.1-" + args.triple
    require(f"host: {args.triple}" in run("rustc", pin, "-Vv").splitlines(), "wrong rust compiler host")
    out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="owned-fp-composition-") as scratch:
        elf, compiled = compile_elf(Path(scratch), pin, args.triple)
        if args.compare_current:
            require((compiled["elf_bytes"], compiled["elf_sha256"]) == BASELINE_ELFS[args.triple],
                    "host must reproduce the exact originally measured ELF")
        before = witness(baseline, elf, compiled["elf_sha256"], pin, False, out / "before.txt")
        proof = {"baseline_revision": BASE, "driver": git(ROOT, "rev-parse", "HEAD"), "host": args.triple,
                 "compiled_once": compiled, "baseline": before, "software_only": True}
        if args.compare_current:
            after = witness(ROOT, elf, compiled["elf_sha256"], pin, True, out / "after.txt")
            require(after["rows"][:3] == before["rows"][:3], "old selector evidence changed")
            require(after["rows"][3]["rgba"] != before["rows"][3]["rgba"], "combined frame must differ")
            proof["same_elf_explicit_combination"] = after
        (out / "fp-composition-proof.json").write_text(json.dumps(proof, indent=2) + "\n", encoding="utf-8")
        print("WAVE73 " + json.dumps(proof))


if __name__ == "__main__":
    main()
