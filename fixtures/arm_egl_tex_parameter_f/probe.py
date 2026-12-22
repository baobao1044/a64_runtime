"""Compile an owned AArch64 GLES texture fixture and verify actual LOD state."""
import argparse
import hashlib
import json
import os
import platform
import re
import runpy
import struct
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
WAVE28 = HERE.parent / "arm_egl_clear_color" / "probe.py"
TOOLS = runpy.run_path(str(WAVE28))
run, llvm, require, git = (TOOLS[k] for k in ("run", "llvm", "require", "git"))
BASE = "02035cb53d5f0fcee100d0ac1caa99f2b893f316"
TEST = "bionic_jni_bridge::owned_tex_parameter_f::clang_guest_tex_parameter_f_uses_separate_register_banks"
EXPECTED_CHANGES = {
    ".github/workflows/a64-wave-29-owned-tex-parameter-f.yml",
    "docs/OWNED-GL-TEX-PARAMETER-F-AAPCS64.md",
    "fixtures/arm_egl_tex_parameter_f/caller.c",
    "fixtures/arm_egl_tex_parameter_f/owned_tex_parameter_f.rs",
    "fixtures/arm_egl_tex_parameter_f/probe.py",
    "src/bionic_jni_bridge.rs",
    "src/guest_gles_bridge.rs",
}


def build(work, pin, triple):
    clang = llvm("clang")
    require(clang is not None, "official Clang with AArch64 support is required")
    if lld := llvm("ld.lld"):
        ld = (lld,)
    else:
        sysroot = Path(run("rustc", pin, "--print", "sysroot").strip())
        lld = sysroot / "lib" / "rustlib" / triple / "bin" / (
            "rust-lld.exe" if platform.system() == "Windows" else "rust-lld"
        )
        require(lld.is_file(), "neither LLD nor pinned rust-lld is installed")
        ld = (str(lld), "-flavor", "gnu")
    opts = (
        "--target=aarch64-unknown-linux-gnu", "-O2", "-ffreestanding", "-fPIC",
        "-fno-builtin", "-fno-stack-protector", "-fno-ident", "-fno-unwind-tables",
        "-fno-asynchronous-unwind-tables", "-fno-addrsig", "-Wall", "-Wextra", "-Werror",
    )
    src = HERE / "caller.c"
    asm, obj, elf = (work / n for n in ("caller.s", "caller.o", "libownedtex.so"))
    run(clang, *opts, "-S", src, "-o", asm, timeout=30)
    block = re.search(r"^fixture_set_lod:.*?^\.Lfunc_end[0-9]+:", asm.read_text(encoding="utf-8"), re.M | re.S)
    require(block is not None, "the compiler produced no mixed-argument test")
    insns = [re.sub(r"\s+", " ", line.split("//", 1)[0].strip()) for line in block[0].splitlines()[1:-1]
             if re.match(r"^\s*\w+\s+", line)]
    require(insns == ["ldr s0, [x3]", "b glTexParameterf"],
            "expected Clang to load S0 and preserve W0, W1 and the unused W2")
    run(clang, *opts, "-c", src, "-o", obj, timeout=30)
    run(*ld, "-m", "aarch64linux", "-shared", "--build-id=none", "--hash-style=sysv",
        "--no-relax", "-z", "noexecstack", "-z", "relro", "-z", "now", "-soname",
        elf.name, obj, "-o", elf, timeout=30)
    data = elf.read_bytes()
    require(data[:7] == b"\x7fELF\x02\x01\x01" and struct.unpack_from("<HH", data, 16) == (3, 183),
            "the build output is not AArch64 ELF64 ET_DYN")
    linked_mixed_plt = None
    if objdump := llvm("llvm-objdump"):
        disasm = run(objdump, "--disassemble", "--no-show-raw-insn", elf, timeout=30)
        linked_mixed_plt = bool(re.search(r"^\s*[0-9a-f]+:\s+b\s+[^\n]*<glTexParameterf@plt>\s*$",
                                         disasm, re.M))
        require(linked_mixed_plt, "linked AArch64 call does not use the glTexParameterf PLT")
    return elf, {
        "clang": run(clang, "--version", timeout=30).splitlines()[0],
        "lld": run(*ld, "--version", timeout=30).splitlines()[0],
        "compiler_lowering": insns, "linked_mixed_plt": linked_mixed_plt,
        "source_sha256": hashlib.sha256(src.read_bytes()).hexdigest(),
        "object_sha256": hashlib.sha256(obj.read_bytes()).hexdigest(),
        "elf_sha256": hashlib.sha256(data).hexdigest(), "elf_bytes": len(data),
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--triple", required=True, choices=("x86_64-pc-windows-msvc", "x86_64-unknown-linux-gnu"))
    p.add_argument("--out", required=True, type=Path)
    p.add_argument("--verify-commit", action="store_true")
    a = p.parse_args()
    win = a.triple.endswith("-msvc")
    require(platform.system() == ("Windows" if win else "Linux"), "unexpected host OS")
    pin = f"+1.100.1-{a.triple}"
    require(f"host: {a.triple}" in run("rustc", pin, "-Vv").splitlines(), "unexpected Rust host")
    revision = git("rev-parse", "HEAD")
    if a.verify_commit:
        require(git("rev-parse", "HEAD^") == BASE, "unexpected Wave 28 baseline")
        require(set(git("diff", "--name-only", BASE, revision).splitlines()) == EXPECTED_CHANGES,
                "unreviewed code, including prior fixtures")
        require(not git("status", "--porcelain", "--untracked-files=no"), "dirty tracked checkout")
    with tempfile.TemporaryDirectory(prefix="owned-gl-tex-parameter-f-") as tmp:
        temp = Path(tmp)
        elf, compiled = build(temp, pin, a.triple)
        env = dict(os.environ, A64_OWNED_TEX_PARAMETER_F_ELF=str(elf))
        cargo = ("cargo", pin, "test", "--offline", "--locked", "--release")
        trace = run(*cargo, "--lib", TEST, "--", "--exact", "--ignored", "--nocapture", env=env)
        print(trace, end="")
        tag = "EGL_WAVE29_PROOF "
        rows = [json.loads(line.removeprefix(tag)) for line in trace.splitlines() if line.startswith(tag)]
        require(len(rows) == 1, "missing measured AArch64 mixed register proof")
        observed = rows[0]
        oracle = {
            "backend": "software", "aapcs64_lod": [-2.25, 3.75],
            "aapcs64_zero_with_nan_w2": [0.0, 3.75], "legacy_lod": [0.5, 7.0],
            "clear_color_only_lod": [0.5, 7.0], "first_after_rebind": [0.0, 2.5],
            "second_lod": [-8.0, 1.25], "guest_errors": [0x502, 0x502, 0x502, 0x500, 0],
            "angle_tested": False, "lod_sampling_tested": False,
        }
        require(all(observed.get(k) == v for k, v in oracle.items()), "exact texture-state oracle disagrees")
        for key in ("legacy_dbt", "clear_color_only_dbt", "aapcs64_dbt"):
            instructions, native, fallback, traps = observed[key]
            valid = native > 0 and 0 <= fallback < instructions if win else native == 0 and fallback == instructions
            require(instructions > traps > 0 and valid, f"unexpected {key} CPU counts")
        prior = temp / "clear-color-regression.json"
        result = run(sys.executable, "-B", WAVE28, "--triple", a.triple, "--out", prior)
        print(result, end="")
        prior_observations = json.loads(prior.read_text(encoding="utf-8"))
        require(prior_observations["tested_commit"] == revision
                and prior_observations["wave27_legacy_oracle_passed"],
                "missing prior owned software regressions")
        a.out.parent.mkdir(parents=True, exist_ok=True)
        with a.out.open("x", encoding="utf-8") as f:
            json.dump({
                "runtime_base": BASE, "tested_commit": revision, "rust_host": a.triple,
                "compiled_c": compiled, "observed": observed,
                "wave28_clear_color": prior_observations,
            }, f, indent=2)
            f.write("\n")
        print(f"Owned mixed-call AArch64 ELF SHA-256: {compiled['elf_sha256']}")


if __name__ == "__main__":
    main()
