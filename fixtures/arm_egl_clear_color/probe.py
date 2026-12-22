"""Compile and execute the owned freestanding AArch64 glClearColor ELF."""
import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BASE = "ec9ad5d35eca0de4d6c620efa7522687e136b84e"
ABI_TEST = "bionic_jni_bridge::owned_clear_color::clang_guest_clear_color_uses_explicit_aapcs64_opt_in"
LEGACY_TEST = "bionic_jni_bridge::owned_pbuffer::real_guest_egl_software_asymmetric_readback_and_recreate"
EXPECTED_CHANGES = {
    ".github/workflows/a64-wave-28-owned-clear-color.yml",
    "docs/OWNED-GL-CLEAR-COLOR-AAPCS64.md",
    "fixtures/arm_egl_clear_color/caller.c",
    "fixtures/arm_egl_clear_color/owned_clear_color.rs",
    "fixtures/arm_egl_clear_color/probe.py",
    "src/bionic_jni_bridge.rs",
    "src/guest_dbt.rs",
}


def require(test, reason):
    if not test:
        raise SystemExit(reason)


def run(*args, env=None, timeout=500):
    return subprocess.run(args, cwd=ROOT, env=env, check=True, text=True,
                          encoding="utf-8", errors="strict", timeout=timeout,
                          stdout=subprocess.PIPE).stdout


def git(*args):
    return run("git", *args, timeout=20).strip()


def llvm(name):
    for candidate in (name, *(f"{name}-{n}" for n in range(24, 16, -1))):
        if exe := shutil.which(candidate):
            return exe
    win_path = Path("C:/Program Files/LLVM/bin") / (name + ".exe")
    if platform.system() == "Windows" and win_path.is_file():
        return str(win_path)
    return None


def check_assembly(asm):
    names = ("fixture_set_asymmetric", "fixture_set_zero", "fixture_set_across_trap")
    bodies = {}
    for name in names:
        match = re.search(rf"^{name}:.*?^\.Lfunc_end[0-9]+:", asm, re.M | re.S)
        require(match is not None, f"missing compiler function {name}")
        block = match[0]
        require(re.search(r"^\s*b\s+glClearColor\s*$", block, re.M),
                f"{name}: no direct AArch64 glClearColor tail call")
        bodies[name] = block
        if name != names[-1]:
            for lane in range(4):
                require(re.search(rf"^\s*\w+\s+[sdv]{lane}(?:[. ,\t]|$)", block, re.M),
                        f"{name}: compiler did not initialize V{lane}")
            require(not re.search(r"^\s*\w+\s+[wx][0-3](?:[ ,\t]|$)", block, re.M),
                    f"{name}: compiler overwrote the conflicting GPRs")
    halves = re.split(r"^\s*bl\s+glGetError\s*$", bodies[names[-1]], flags=re.M)
    require(len(halves) == 2, "missing intervening owned guest call")
    saved = set()
    for lane in range(4):
        move = re.search(rf"^\s*fmov\s+s{lane},\s*s(8|9|1[0-5])\s*$", halves[1], re.M)
        require(move is not None and re.search(rf"^\s*ldr\s+s{move[1]},", halves[0], re.M),
                f"no compiler-saved SIMD value surviving the call for S{lane}")
        saved.add(move[1])
    require(len(saved) == 4, "expected four independently saved floats")
    return {
        name: [line.split("//", 1)[0].strip() for line in block.splitlines()[1:-1]
               if re.match(r"^\s*\w+\s+", line)]
        for name, block in bodies.items()
    }


def build_elf(work, pin, triple):
    clang = llvm("clang")
    require(clang is not None, "official Clang with AArch64 support is required")
    lld = llvm("ld.lld")
    if lld is None:
        sysroot = Path(run("rustc", pin, "--print", "sysroot").strip())
        lld = sysroot / "lib" / "rustlib" / triple / "bin" / (
            "rust-lld.exe" if platform.system() == "Windows" else "rust-lld"
        )
        require(lld.is_file(), "neither LLD nor pinned rust-lld is available")
        ld = (str(lld), "-flavor", "gnu")
    else:
        ld = (lld,)
    opts = (
        "--target=aarch64-unknown-linux-gnu", "-O2", "-ffreestanding", "-fPIC",
        "-fno-builtin", "-fno-stack-protector", "-fno-ident", "-fno-unwind-tables",
        "-fno-asynchronous-unwind-tables", "-fno-addrsig", "-Wall", "-Wextra", "-Werror",
    )
    src = HERE / "caller.c"
    asm, obj, elf = (work / name for name in ("caller.s", "caller.o", "libownedclear.so"))
    run(clang, *opts, "-S", src, "-o", asm, timeout=30)
    lowered = check_assembly(asm.read_text(encoding="utf-8"))
    run(clang, *opts, "-c", src, "-o", obj, timeout=30)
    run(*ld, "-m", "aarch64linux", "-shared", "--build-id=none", "--hash-style=sysv",
        "--no-relax", "-z", "noexecstack", "-z", "norelro", "-soname", elf.name,
        obj, "-o", elf, timeout=30)
    data = elf.read_bytes()
    require(data[:7] == b"\x7fELF\x02\x01\x01" and struct.unpack_from("<HH", data, 16) == (3, 183),
            "not an AArch64 ELF64 ET_DYN from Clang/LLD")
    imports = None
    if objdump := llvm("llvm-objdump"):
        disasm = run(objdump, "--disassemble", "--no-show-raw-insn", elf, timeout=30)
        expected = {"glClearColor": 3, "glClear": 1, "glReadPixels": 1, "glGetError": 2}
        imports = {symbol: len(re.findall(
            rf"^\s*[0-9a-f]+:\s+bl?\s+[^\n]*<{symbol}@plt>\s*$", disasm, re.M
        )) for symbol in expected}
        require(imports == expected, "linked ELF does not call the expected PLT imports")
    return elf, {
        "clang": run(clang, "--version", timeout=30).splitlines()[0],
        "lld": run(*ld, "--version", timeout=30).splitlines()[0],
        "compiler_assembly_samples": lowered,
        "linked_plt_call_counts": imports,
        "caller_source_sha256": hashlib.sha256(src.read_bytes()).hexdigest(),
        "caller_object_sha256": hashlib.sha256(obj.read_bytes()).hexdigest(),
        "guest_elf_sha256": hashlib.sha256(data).hexdigest(),
        "guest_elf_bytes": len(data),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--triple", required=True, choices=("x86_64-pc-windows-msvc", "x86_64-unknown-linux-gnu"))
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--verify-commit", action="store_true")
    a = parser.parse_args()
    win = a.triple.endswith("-msvc")
    require(platform.system() == ("Windows" if win else "Linux"), "unexpected host OS")
    pin = f"+1.100.1-{a.triple}"
    require(f"host: {a.triple}" in run("rustc", pin, "-Vv").splitlines(), "unexpected Rust host")
    revision = git("rev-parse", "HEAD")
    if a.verify_commit:
        require(git("rev-parse", "HEAD^") == BASE, "unexpected runtime base")
        require(set(git("diff", "--name-only", BASE, "HEAD").splitlines()) == EXPECTED_CHANGES,
                "unreviewed source changes")
        require(not git("status", "--porcelain", "--untracked-files=no"), "dirty checkout")
    with tempfile.TemporaryDirectory(prefix="owned-gl-clear-color-") as tmp:
        elf, compilation = build_elf(Path(tmp), pin, a.triple)
        env = dict(os.environ, A64_OWNED_CLEAR_COLOR_ELF=str(elf))
        cargo = ("cargo", pin, "test", "--offline", "--locked", "--release")
        trace = run(*cargo, "--lib", ABI_TEST, "--", "--exact", "--ignored", "--nocapture", env=env)
        print(trace, end="")
        tag = "EGL_WAVE28_PROOF "
        rows = [json.loads(line.removeprefix(tag)) for line in trace.splitlines() if line.startswith(tag)]
        require(len(rows) == 1, "missing measured AArch64 ClearColor proof")
        proof = rows[0]
        expected = {
            "backend": "software", "legacy_asymmetric": [255, 0, 0, 255],
            "legacy_zero_call": [255, 255, 255, 255], "aapcs64_asymmetric": [64, 191, 255, 0],
            "aapcs64_zero_call": [0, 0, 0, 0], "aapcs64_across_trap": [255, 32, 0, 128],
            "traps_per_simple_render": 4, "traps_for_preserved_render": 5, "pixels_per_render": 4,
            "readback_guards": True,
        }
        require(all(proof.get(k) == v for k, v in expected.items()), "software pixel oracle disagrees")
        for key in ("legacy_rgb_dbt", "legacy_zero_dbt", "aapcs64_rgb_dbt",
                    "aapcs64_zero_dbt", "aapcs64_across_trap_dbt"):
            inst, native, fallback = proof[key]
            require(inst > 4 and ((native > 0 and fallback == 0) if win else (native == 0 and fallback == inst)),
                    f"unexpected {key} DBT counters")
        legacy = run(*cargo, "--lib", LEGACY_TEST, "--", "--exact", "--nocapture")
        print(legacy, end="")
        require("test result: ok. 1 passed; 0 failed" in legacy, "Wave 27 software regression failed")
        a.out.parent.mkdir(parents=True, exist_ok=True)
        with a.out.open("x", encoding="utf-8") as f:
            json.dump({
                "runtime_base": BASE, "tested_commit": revision, "rust_host": a.triple,
                "compiled_c": compilation, "observed": proof, "wave27_legacy_oracle_passed": True,
                "angle_tested": False, "visible_surface_tested": False, "android_tested": False,
            }, f, indent=2)
            f.write("\n")
        print(f"Owned AArch64 ELF SHA-256: {compilation['guest_elf_sha256']}")


if __name__ == "__main__":
    main()
