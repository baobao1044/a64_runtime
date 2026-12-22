"""Same owned Clang DSO: exact Wave42 unresolved import vs typed software state."""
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
BASE = "a6cf96587fa8410d7996db9f570b1633ad803855"
TEST = "bionic_jni_bridge::owned_uniform_1f::owned_gl_uniform_1f_uses_w0_and_s0_for_scalar_software_state"
TAG = "OWNED_UNIFORM_PROOF "
TOOLS = runpy.run_path(str(HERE.parent / "arm_egl_clear_color" / "probe.py"))
run, llvm, require = (TOOLS[k] for k in ("run", "llvm", "require"))


def command(cwd, *args, env=None, timeout=500):
    return subprocess.check_output(args, cwd=cwd, env=env, text=True,
                                   encoding="utf-8", timeout=timeout)


def git(root, *args):
    return command(root, "git", *args, timeout=30).strip()


def build(tmp, pin, triple):
    clang, objdump = llvm("clang"), llvm("llvm-objdump")
    require(clang and objdump, "official Clang and llvm-objdump with AArch64 support are required")
    if lld := llvm("ld.lld"):
        ld = (lld,)
    else:
        sysroot = Path(run("rustc", pin, "--print", "sysroot").strip())
        lld = sysroot / "lib" / "rustlib" / triple / "bin" / (
            "rust-lld.exe" if triple.endswith("-msvc") else "rust-lld")
        require(lld.is_file(), "official LLD or pinned rust-lld is required")
        ld = (str(lld), "-flavor", "gnu")
    opts = (
        "--target=aarch64-unknown-linux-gnu", "-O2", "-ffreestanding", "-fPIC",
        "-fno-builtin", "-fno-stack-protector", "-fno-ident", "-fno-unwind-tables",
        "-fno-asynchronous-unwind-tables", "-fno-addrsig", "-Wall", "-Wextra", "-Werror",
    )
    source = HERE / "caller.c"
    asm, obj, elf = (tmp / n for n in ("caller.s", "caller.o", "libowned_uniform.so"))
    run(clang, *opts, "-S", source, "-o", asm, timeout=30)
    block = re.search(r"^owned_set_scalar:.*?^\.Lfunc_end\d+:", asm.read_text(encoding="utf-8"), re.M | re.S)
    require(block, "missing compiled mixed-bank glUniform1f call")
    instructions = [re.sub(r"\s+", " ", line.split("//", 1)[0].strip())
                    for line in block[0].splitlines()[1:-1] if re.match(r"^\s*\w+\s+", line)]
    require(instructions == ["ldr s0, [x2]", "b glUniform1f"],
            "expected Clang to load S0 and preserve W0 location and W1 poison")
    run(clang, *opts, "-c", source, "-o", obj, timeout=30)
    run(*ld, "-m", "aarch64linux", "-shared", "--build-id=none", "--hash-style=sysv",
        "--no-relax", "-z", "noexecstack", "-z", "relro", "-z", "now",
        "-soname", elf.name, obj, "-o", elf, timeout=30)
    data = elf.read_bytes()
    require(data[:7] == b"\x7fELF\x02\x01\x01" and struct.unpack_from("<HH", data, 16) == (3, 183),
            "expected a little-endian AArch64 ELF64 ET_DYN")
    disasm = run(objdump, "--disassemble", "--no-show-raw-insn", elf, timeout=30)
    for name in ("glUniform1f", "glGetUniformLocation", "glCreateProgram", "eglMakeCurrent"):
        require(re.search(rf"^\s*[0-9a-f]+:\s+bl?\s+[^\n]*<{name}@plt>\s*$", disasm, re.M),
                f"missing exact linked {name} PLT call")
    return elf, {
        "compiler_lowering": instructions, "clang": run(clang, "--version", timeout=30).splitlines()[0],
        "lld": run(*ld, "--version", timeout=30).splitlines()[0], "elf_bytes": len(data),
        "elf_sha256": hashlib.sha256(data).hexdigest(),
        "source_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
    }


def parse_result(output, tag):
    rows = [json.loads(line[len(tag):]) for line in output.splitlines() if line.startswith(tag)]
    require(len(rows) == 1, f"missing {tag.strip()} receipt")
    return rows[0]


def baseline_check(baseline, pin, elf, digest, temp, windows):
    require(git(baseline, "rev-parse", "HEAD") == BASE and not git(baseline, "status", "--porcelain"),
            "baseline must be an exact clean Wave42 checkout")
    require(hashlib.sha256(elf.read_bytes()).hexdigest() == digest, "compiled ELF changed")
    print(command(baseline, "cargo", pin, "build", "--release", "--offline", "--locked", "--lib"), end="")
    exe = temp / ("baseline-observer.exe" if windows else "baseline-observer")
    print(command(baseline, "rustc", pin, "--edition", "2024", "-C", "opt-level=3",
                  "--extern", "a64_runtime=target/release/liba64_runtime.rlib",
                  "-L", "dependency=target/release/deps", str(HERE / "baseline.rs"), "-o", str(exe)), end="")
    output = command(baseline, str(exe), str(elf), timeout=30)
    print(output, end="")
    report = parse_result(output, "BASELINE_UNIFORM_PROOF ")
    require(report == {"unresolved": "glUniform1f", "mode_count": 4, "guest_executed": False},
            "baseline unexpectedly resolved the import")
    require(not git(baseline, "status", "--porcelain"), "baseline changed")
    require(hashlib.sha256(elf.read_bytes()).hexdigest() == digest, "compiled ELF changed")
    return report


def run_sinf_regression(tmp, pin, triple):
    prior = runpy.run_path(str(HERE.parent / "arm_libm_sinf" / "probe.py"))
    work = tmp / "original-sinf"
    work.mkdir()
    elf, compilation = prior["build"](work, pin, triple)
    observation = prior["witness"](ROOT, pin, elf, compilation["elf_sha256"], True)
    require(observation["sinf_opt_in"] is True and observation["plt_traps"] == 8
            and observation["legacy_gl_clear_color_pixel"] == [255, 0, 0, 255],
            "previous sinf and its legacy GLES control must still work")
    return {"compilation": compilation, "observation": observation}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--baseline", required=True, type=Path)
    p.add_argument("--triple", required=True, choices=("x86_64-pc-windows-msvc", "x86_64-unknown-linux-gnu"))
    p.add_argument("--out", required=True, type=Path)
    a = p.parse_args()
    win = a.triple.endswith("-msvc")
    require(platform.system() == ("Windows" if win else "Linux"), "wrong runner OS")
    pin = f"+1.100.1-{a.triple}"
    require(f"host: {a.triple}" in run("rustc", pin, "-Vv").splitlines(), "wrong compiler host")
    candidate = git(ROOT, "rev-parse", "HEAD")
    require(candidate != BASE and git(ROOT, "merge-base", BASE, candidate) == BASE
            and not git(ROOT, "status", "--porcelain"), "unexpected candidate checkout")
    with tempfile.TemporaryDirectory(prefix="owned-scalar-uniform-") as folder:
        temp = Path(folder)
        elf, compiled = build(temp, pin, a.triple)
        sha = compiled["elf_sha256"]
        before = baseline_check(a.baseline.resolve(), pin, elf, sha, temp, win)
        output = command(ROOT, "cargo", pin, "test", "--release", "--offline", "--locked", "--lib", TEST,
                         "--", "--ignored", "--exact", "--nocapture",
                         env=dict(os.environ, A64_OWNED_UNIFORM_1F_ELF=str(elf)))
        print(output, end="")
        after = parse_result(output, TAG)
        require(hashlib.sha256(elf.read_bytes()).hexdigest() == sha, "candidate ELF changed")
        require(all(after.get(key) == value for key, value in {
            "backend": "software", "pixel_tested": False,
            "initial_scalar_bits": 0x3e800000, "second_program_bits": 0x80000000,
            "relinked_scalar_bits": 0xc0200000, "invalid_calls_unchanged": True,
            "legacy_remains_unresolved": True,
        }.items()), "measured typed uniform state differs from the fixture oracle")
        i, n, f = (after[key] for key in ("retired", "native_entries", "interpreter_steps"))
        require(n > 0 and f < i if win else n == 0 and f == i, "unexpected host backend")
        previous = run_sinf_regression(temp, pin, a.triple)
        a.out.parent.mkdir(parents=True, exist_ok=True)
        with a.out.open("x", encoding="utf-8") as stream:
            json.dump({"old_runtime": BASE, "new_runtime": candidate, "host": a.triple,
                       "same_owned_elf": compiled, "before": before, "after": after,
                       "current_sinf_regression": previous}, stream, indent=2)
            stream.write("\n")
        print(f"Same owned AArch64 ELF: {sha} ({compiled['elf_bytes']} bytes)")


if __name__ == "__main__":
    main()
