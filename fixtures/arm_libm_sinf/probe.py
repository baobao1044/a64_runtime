"""Build one owned Clang AArch64 ELF and compare public baseline/candidate."""
import argparse
import hashlib
import json
import os
import platform
import re
import runpy
import struct
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
TOOLS = runpy.run_path(str(HERE.parent / "arm_egl_clear_color" / "probe.py"))
run, llvm, require = (TOOLS[k] for k in ("run", "llvm", "require"))
BASE = "855f1635e6dfe4f0f1d2b6f3bde434d68b85e232"
TEST = "bionic_jni_bridge::owned_sinf::clang_owned_sinf_reads_and_returns_s0"
TAG = "OWNED_SINF_PROOF "


def git(root, *args):
    return subprocess.check_output(("git", "-C", str(root), *args),
                                   text=True, encoding="utf-8", timeout=30).strip()


def verify_assembly(asm):
    lowered = {}
    for name, calls in (("owned_sinf_bits", 1), ("owned_sinf_twice_bits", 2)):
        block = re.search(rf"^{name}:.*?^\.Lfunc_end\d+:", asm, re.M | re.S)
        require(block, f"missing Clang function {name}")
        insns = [re.sub(r"\s+", " ", line.split("//", 1)[0].strip())
                 for line in block[0].splitlines()[1:-1] if re.match(r"^\s*\w+\s+", line)]
        steps = [i for i, instr in enumerate(insns) if instr == "bl sinf"]
        require(len(steps) == calls, f"{name} did not use a normal sinf call")
        before = insns[:steps[0]]
        require("ldr s0, [x1]" in before and not any(
            re.match(r"^\w+ [wx]0(?:,|$)", instr) for instr in before),
            f"{name} did not load S0 while preserving the conflicting W0")
        require("fmov w0, s0" in insns[steps[-1] + 1:], f"{name} did not read S0 after return")
        if calls == 2:
            require(steps[1] == steps[0] + 1, "the second call did not consume the first S0 result")
        lowered[name] = insns
    return lowered


def build(tmp, pin, triple):
    clang, objdump = llvm("clang"), llvm("llvm-objdump")
    require(clang and objdump, "official Clang and llvm-objdump with AArch64 support are required")
    if lld := llvm("ld.lld"):
        ld = (lld,)
    else:
        sysroot = Path(run("rustc", pin, "--print", "sysroot").strip())
        lld = sysroot / "lib" / "rustlib" / triple / "bin" / (
            "rust-lld.exe" if triple.endswith("-msvc") else "rust-lld")
        require(lld.is_file(), "official LLD or the pinned toolchain's rust-lld is required")
        ld = (str(lld), "-flavor", "gnu")
    opts = (
        "--target=aarch64-unknown-linux-gnu", "-O2", "-ffreestanding", "-fPIC",
        "-fno-builtin", "-fno-stack-protector", "-fno-ident", "-fno-unwind-tables",
        "-fno-asynchronous-unwind-tables", "-fno-addrsig", "-Wall", "-Wextra", "-Werror",
    )
    source = HERE / "caller.c"
    asm, obj, elf = (tmp / n for n in ("caller.s", "caller.o", "libowned_sinf.so"))
    run(clang, *opts, "-S", source, "-o", asm, timeout=30)
    lowered = verify_assembly(asm.read_text(encoding="utf-8"))
    run(clang, *opts, "-c", source, "-o", obj, timeout=30)
    run(*ld, "-m", "aarch64linux", "-shared", "--build-id=none", "--hash-style=sysv",
        "--no-relax", "-z", "noexecstack", "-z", "relro", "-z", "now", "-soname",
        elf.name, obj, "-o", elf, timeout=30)
    data = elf.read_bytes()
    require(data[:7] == b"\x7fELF\x02\x01\x01" and struct.unpack_from("<HH", data, 16) == (3, 183),
            "expected a little-endian AArch64 ELF64 ET_DYN")
    disasm = run(objdump, "--disassemble", "--no-show-raw-insn", elf, timeout=30)
    plt_calls = re.findall(r"^\s*[0-9a-f]+:\s+bl\s+[^\n]*<sinf@plt>\s*$", disasm, re.M)
    require(len(plt_calls) == 3, "expected three calls to the exact sinf ELF PLT import")
    return elf, {
        "clang": run(clang, "--version", timeout=30).splitlines()[0],
        "llvm_objdump": run(objdump, "--version", timeout=30).splitlines()[0],
        "lld": run(*ld, "--version", timeout=30).splitlines()[0],
        "source_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
        "elf_sha256": hashlib.sha256(data).hexdigest(),
        "elf_bytes": len(data),
        "sinf_plt_calls_in_elf": len(plt_calls),
        "compiler_lowering": lowered,
    }


def witness(path, pin, elf, sha, expected_opt_in):
    require(hashlib.sha256(elf.read_bytes()).hexdigest() == sha, "compiled ELF changed")
    env = dict(os.environ, A64_OWNED_SINF_ELF=str(elf))
    command = ("cargo", pin, "test", "--release", "--offline", "--locked", "--lib", TEST,
               "--", "--ignored", "--exact", "--nocapture")
    output = subprocess.check_output(command, cwd=path, env=env, text=True, encoding="utf-8",
                                     timeout=500)
    print(output, end="")
    rows = [json.loads(line[len(TAG):]) for line in output.splitlines() if line.startswith(TAG)]
    require(len(rows) == 1 and rows[0]["sinf_opt_in"] == expected_opt_in,
            "missing proof for the requested ABI mode")
    require(hashlib.sha256(elf.read_bytes()).hexdigest() == sha, "tested ELF changed")
    if expected_opt_in:
        require("OWNED_SINF_GLES_CONTROL [255, 0, 0, 255]" in output.splitlines(),
                "sinf opt-in must not switch the legacy glClearColor convention")
        rows[0]["legacy_gl_clear_color_pixel"] = [255, 0, 0, 255]
    return rows[0]


def baseline_witness(baseline, pin, elf, sha):
    require(git(baseline, "rev-parse", "HEAD") == BASE, "unexpected baseline revision")
    require(not git(baseline, "status", "--porcelain"), "baseline needs a separate clean checkout")
    source = baseline / "src" / "bionic_jni_bridge.rs"
    original = source.read_bytes()
    hook = baseline / "src" / "wave42_sinf_observer.rs"
    template = (HERE / "owned_sinf.rs").read_text(encoding="utf-8")
    replacements = {
        "const EXPECT_AAPCS64: bool = true;": "const EXPECT_AAPCS64: bool = false;",
        "BionicJniBridge::link_with_aapcs64_sinf(&dsos)": (
            "BionicJniBridge::link_with_aapcs64_gl_clear_color_and_tex_parameter_f(&dsos)"),
    }
    for old, new in replacements.items():
        require(template.count(old) == 1, "test hook changed")
        template = template.replace(old, new)
    try:
        hook.write_text(template, encoding="utf-8")
        suffix = b'\n#[cfg(test)]\n#[path = "wave42_sinf_observer.rs"]\nmod owned_sinf;\n'
        source.write_bytes(original + suffix)
        require(source.read_bytes()[:-len(suffix)] == original, "baseline implementation changed")
        return witness(baseline, pin, elf, sha, False)
    finally:
        source.write_bytes(original)
        hook.unlink(missing_ok=True)
        require(not git(baseline, "status", "--porcelain"), "baseline not restored")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--baseline", required=True, type=Path, help="disposable clean exact Wave37 checkout")
    p.add_argument("--triple", required=True, choices=("x86_64-pc-windows-msvc", "x86_64-unknown-linux-gnu"))
    p.add_argument("--out", required=True, type=Path)
    a = p.parse_args()
    win = a.triple.endswith("-msvc")
    require(platform.system() == ("Windows" if win else "Linux"), "wrong host OS")
    pin = f"+1.100.1-{a.triple}"
    require(f"host: {a.triple}" in run("rustc", pin, "-Vv").splitlines(), "wrong Rust host")
    candidate = git(ROOT, "rev-parse", "HEAD")
    require(candidate != BASE and git(ROOT, "merge-base", BASE, candidate) == BASE,
            "candidate is not based on Wave37")
    require(not git(ROOT, "status", "--porcelain"), "candidate must be clean")
    with tempfile.TemporaryDirectory(prefix="owned-sinf-") as work:
        elf, compiled = build(Path(work), pin, a.triple)
        sha = compiled["elf_sha256"]
        before = baseline_witness(a.baseline.resolve(), pin, elf, sha)
        after = witness(ROOT, pin, elf, sha, True)
        require(before["input_bits"] == after["input_bits"], "inputs changed across runs")
        require(before["output_bits"] != after["output_bits"], "no measured return change")
        for row in (before, after):
            native, fallback, retired = (row[key] for key in ("native_entries", "interpreter_steps", "retired"))
            require(row["plt_traps"] == 8 and retired > 8, "unexpected guest path")
            require((native > 0 and fallback < retired) if win else (native == 0 and fallback == retired),
                    "unexpected backend")
        a.out.parent.mkdir(parents=True, exist_ok=True)
        with a.out.open("x", encoding="utf-8") as output:
            json.dump({"baseline": BASE, "candidate": candidate, "host": a.triple,
                       "verified_same_elf": compiled, "before": before, "after": after},
                      output, indent=2)
            output.write("\n")
        print(f"Same owned AArch64 ELF: {sha} ({compiled['elf_bytes']} bytes)")


if __name__ == "__main__":
    main()
