"""Measure only owned Clang AArch64 fmodf; baseline test overlay is restored."""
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
BASE = "53591696a40c588cbf7dddcb3b4fafc377e5f5a1"
BASE_TREE = "649f0d84624095ad441908095e2e9f4aa8582bd2"
BASELINE_ELF_SHA = {
    "x86_64-unknown-linux-gnu": "53ad6703e2f8998a125d769359a32fc7ebb3d1b9a75d357e6496ab6a4720aec6",
    "x86_64-pc-windows-msvc": "b2db6c74df96b6878a28a3832557a5c423e1bf35a48126a44b105c89d7adb8b7",
}
TOOLS = runpy.run_path(str(HERE.parent / "arm_egl_clear_color" / "probe.py"))
run, llvm, require = (TOOLS[k] for k in ("run", "llvm", "require"))
TEST = "bionic_jni_bridge::owned_fmodf_observer::real_owned_fmodf_plt_two_fp_inputs_and_return"
TAG = "OWNED_FMODF_PROOF "


def git(path, *args):
    return subprocess.check_output(("git", "-C", str(path), *args), text=True,
                                   encoding="utf-8", timeout=30).strip()


def sha(path):
    return sha256(path.read_bytes()).hexdigest()


def compilation(work, pin, triple):
    clang, objdump = llvm("clang"), llvm("llvm-objdump")
    require(clang and objdump, "official Clang and LLVM objdump with ARM64 support required")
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
    asm, obj, elf = (work / n for n in ("caller.s", "caller.o", "libowned_fmodf.so"))
    run(clang, *opts, "-S", c, "-o", asm, timeout=45)
    lowered = asm.read_text(encoding="utf-8")
    witnesses = {}
    for name, count in (("owned_fmod_bits", 1), ("owned_fmod_twice_bits", 2)):
        block = re.search(rf"^{name}:.*?^\.Lfunc_end[0-9]+:", lowered, re.M | re.S)
        require(block is not None, "expected original Clang function " + name)
        ops = [re.sub(r"\s+", " ", line.split("//", 1)[0].strip()) for line in block[0].splitlines()[1:-1]
               if re.match(r"^\s*\w+\s+", line)]
        slots = [i for i, instr in enumerate(ops) if instr == "bl fmodf"]
        require(len(slots) == count, "expected ordinary calls instead of an inlined fmod")
        before = ops[:slots[0]]
        require("ldr s0, [x2]" in before and "ldr s1, [x2, #4]" in before and not any(
                re.match(r"^\w+ [wx][01](?:,|$)", instr) for instr in before),
                "expected two S registers without overwriting the unrelated W0/W1")
        require("fmov w0, s0" in ops[slots[-1] + 1:], "ordinary FP result must be read from S0")
        if count == 2:
            between = ops[slots[0] + 1:slots[1]]
            require(len(between) == 1 and re.fullmatch(r"ldr s1, \[x[0-9]+, #8\]", between[0]),
                    "second call must consume previous S0 with a fresh S1")
        witnesses[name] = ops
    run(clang, *opts, "-c", c, "-o", obj, timeout=45)
    run(*cmd, "-m", "aarch64linux", "-shared", "--build-id=none", "--hash-style=sysv",
        "--no-relax", "-z", "noexecstack", "-z", "relro", "-z", "now", "-soname", elf.name,
        obj, "-o", elf, timeout=45)
    raw = elf.read_bytes()
    require(raw[:7] == b"\x7fELF\x02\x01\x01" and struct.unpack_from("<HH", raw, 16) == (3, 183),
            "expected original AArch64 ET_DYN")
    disasm = run(objdump, "--disassemble", "--no-show-raw-insn", str(elf), timeout=45)
    links = re.findall(r"^\s*[0-9a-f]+:\s+bl\s+[^\n]*<fmodf@plt>\s*$", disasm, re.M)
    require(len(links) == 3, "expected exactly three real fmodf PLT sites")
    return elf, {"clang": run(clang, "--version", timeout=30).splitlines()[0],
                 "lld": run(*cmd, "--version", timeout=30).splitlines()[0],
                 "objdump": run(objdump, "--version", timeout=30).splitlines()[0],
                 "source_sha256": sha(c), "elf_bytes": len(raw), "elf_sha256": sha(elf),
                 "raw_plt_sites": len(links), "aarch64_lowering": witnesses}


def witness(root, elf, compiled, pin, candidate, log):
    require(not git(root, "status", "--porcelain", "--untracked-files=no"), "runtime checkout is not clean")
    source = root / "src/bionic_jni_bridge.rs"
    raw = source.read_bytes()
    attach = b'\n#[cfg(test)]\n#[path = "wave72_owned_fmodf_observer.rs"]\nmod owned_fmodf_observer;\n'
    unit = root / "src/wave72_owned_fmodf_observer.rs"
    require(not unit.exists(), "test overlay collided")
    text = (HERE / "observer.rs").read_text(encoding="utf-8")
    if candidate:
        for old, new in {
            "const EXPECT_FP_RESULT: bool = false;": "const EXPECT_FP_RESULT: bool = true;",
            "let mut bridge = BionicJniBridge::link_with_aapcs64_sinf(&dsos).unwrap(); // selected production mode":
                "let mut bridge = BionicJniBridge::link_with_aapcs64_fmodf(&dsos).unwrap(); // selected production mode",
        }.items():
            require(text.count(old) == 1, "observer switch not exact")
            text = text.replace(old, new)
    require(sha(elf) == compiled["elf_sha256"], "ELF differs before test")
    try:
        unit.write_text(text, encoding="utf-8")
        source.write_bytes(raw + attach)
        require(source.read_bytes()[:-len(attach)] == raw, "observer changed runtime implementation")
        cmd = ("cargo", pin, "test", "--offline", "--locked", "--release", "--lib", TEST,
               "--", "--exact", "--ignored", "--nocapture", "--color", "never")
        result = subprocess.run(cmd, cwd=root, env=dict(os.environ, A64_OWNED_FMODF_ELF=str(elf)),
                                text=True, encoding="utf-8", stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                timeout=650)
        log.write_text(result.stdout, encoding="utf-8")
        rows = [json.loads(line.removeprefix(TAG)) for line in result.stdout.splitlines() if line.startswith(TAG)]
        require(result.returncode == 0 and len(rows) == 1 and "test result: ok. 1 passed; 0 failed" in result.stdout,
                "owned real caller did not complete: inspect observer transcript")
        require(sha(elf) == compiled["elf_sha256"], "ELF changed while measured")
        if candidate:
            require("OWNED_FMODF_UNRELATED_LEGACY_SINF_AND_GLES [255, 0, 0, 255]" in result.stdout.splitlines(),
                    "the exact fmodf opt-in must not alter legacy sinf or glClearColor")
        row = rows[0]
        require(row["opt_in"] == candidate and row["plt_traps"] == 12 and
                ((row["native_entries"] > 0 and row["interpreter_steps"] < row["retired"]) if
                 platform.system() == "Windows" else row["native_entries"] == 0
                 and row["interpreter_steps"] == row["retired"]), "scope or counters differ")
        return row
    finally:
        source.write_bytes(raw)
        unit.unlink(missing_ok=True)
        require(not git(root, "status", "--porcelain", "--untracked-files=no"), "test overlay was not restored")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--baseline", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--triple", choices=("x86_64-pc-windows-msvc", "x86_64-unknown-linux-gnu"), required=True)
    ap.add_argument("--compare-current", action="store_true")
    args = ap.parse_args()
    baseline, out = args.baseline.resolve(), args.out.resolve()
    require(baseline != ROOT and baseline not in out.parents and ROOT not in out.parents,
            "use separate clean source and report directories")
    require(git(baseline, "rev-parse", "HEAD") == BASE and git(baseline, "rev-parse", "HEAD^{tree}") == BASE_TREE,
            "expected exact public Wave68 baseline")
    require(git(ROOT, "merge-base", BASE, "HEAD") == BASE, "driver is not based on exact Wave68")
    require(git(ROOT, "diff", "--name-only", BASE, "HEAD", "--", "src") ==
            ("src/bionic_jni_bridge.rs" if args.compare_current else ""), "unexpected runtime source scope")
    pin = "+1.100.1-" + args.triple
    require(f"host: {args.triple}" in run("rustc", pin, "-Vv").splitlines(), "wrong compiler host")
    out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="owned-fmodf-comparison-") as work:
        elf, compiled = compilation(Path(work), pin, args.triple)
        require(compiled["elf_sha256"] == BASELINE_ELF_SHA[args.triple],
                "host compiler must reproduce the original measured baseline ELF")
        before = witness(baseline, elf, compiled, pin, False, out / "baseline-elf.txt")
        proof = {"baseline": BASE, "driver": git(ROOT, "rev-parse", "HEAD"), "host": args.triple,
                 "compiled_once": compiled, "baseline_real_plt": before,
                 "baseline_mismatch_measured": before["actual_bits"] != before["oracle_bits"],
                 "fp_modes": "Before runs actual S0/S1 caller in existing sinf-only FP bank; legacy W0/W1 fmodf is verified separately",
                 "software_only_no_device": True}
        path = out / "fmodf-proof.json"
        path.write_text(json.dumps(proof, indent=2) + "\n", encoding="utf-8")
        if args.compare_current:
            after = witness(ROOT, elf, compiled, pin, True, out / "candidate-elf.txt")
            require(after["inputs_bits"] == before["inputs_bits"] and after["actual_bits"] == before["oracle_bits"]
                    and after["chain_output_bits"] == after["chain_oracle_bits"], "after does not meet oracle")
            proof["same_elf_candidate_real_plt"] = after
            proof["fmodf_opt_in_kept_unrelated_legacy_sinf_and_red_gles"] = True
            # Same known, positive sinf-only production opt-in, independently
            # compiled and executed, not inferred from the fmodf case above.
            sinf = runpy.run_path(str(HERE.parent / "arm_libm_sinf" / "probe.py"))
            sinf_dir = Path(work) / "sinf-control"
            sinf_dir.mkdir()
            sinf_elf, sinf_compiler = sinf["build"](sinf_dir, pin, args.triple)
            proof["existing_sinf_only_control"] = sinf["witness"](
                ROOT, pin, sinf_elf, sinf_compiler["elf_sha256"], True)
            path.write_text(json.dumps(proof, indent=2) + "\n", encoding="utf-8")
        print("WAVE72 " + json.dumps(proof))


if __name__ == "__main__":
    main()
