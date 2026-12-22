"""Replay the identical owned texture-redefinition ELF before and after."""
import argparse
import hashlib
import json
import os
import platform
import re
import runpy
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
WAVE29 = HERE.parent / "arm_egl_tex_parameter_f" / "probe.py"
TOOLS = runpy.run_path(str(WAVE29))
run, llvm, git, require = (TOOLS[k] for k in ("run", "llvm", "git", "require"))
BASE = "053034eb2d8e962f4457b972be439567b1808255"
TEST = "bionic_jni_bridge::owned_tex_redefine::owned_software_tex_redefinition"
TEST_FILES = ("owned_tex_redefine.rs", "texture_test_view.rs")
HOOKS = {
    "src/bionic_jni_bridge.rs": b'\n#[cfg(test)]\n#[path = "../fixtures/arm_egl_tex_redefine/owned_tex_redefine.rs"]\nmod owned_tex_redefine;\n',
    "src/guest_gles_bridge.rs": b'\n#[cfg(test)]\n#[path = "../fixtures/arm_egl_tex_redefine/texture_test_view.rs"]\nmod texture_test_view;\n',
}
EXPECTED = {
    ".github/workflows/a64-wave-30-owned-texture-redefine.yml",
    "docs/OWNED-SOFTWARE-TEXTURE-REDEFINITION.md",
    *(f"fixtures/arm_egl_tex_redefine/{f}" for f in (*TEST_FILES, "caller.c", "probe.py")),
    *HOOKS,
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
    asm, obj, elf = (work / n for n in ("caller.s", "caller.o", "libownedredefine.so"))
    run(clang, *opts, "-S", src, "-o", asm, timeout=30)
    matched = re.search(r"^fx_redefine:.*?^\.Lfunc_end[0-9]+:", asm.read_text(encoding="utf-8"), re.M | re.S)
    require(matched is not None and re.search(r"^\s*bl\s+glTexImage2D\s*$", matched[0], re.M)
            and re.search(r"^\s*str\s+x\d+,\s*\[sp\]", matched[0], re.M),
            "expected compiler-produced glTexImage2D call with ninth argument on the stack")
    run(clang, *opts, "-c", src, "-o", obj, timeout=30)
    run(*ld, "-m", "aarch64linux", "-shared", "--build-id=none", "--hash-style=sysv",
        "--no-relax", "-z", "noexecstack", "-z", "relro", "-z", "now", "-soname", elf.name,
        obj, "-o", elf, timeout=30)
    data = elf.read_bytes()
    require(data[:7] == b"\x7fELF\x02\x01\x01" and struct.unpack_from("<HH", data, 16) == (3, 183),
            "expected an AArch64 ELF64 shared object")
    return elf, {
        "clang": run(clang, "--version", timeout=30).splitlines()[0],
        "lld": run(*ld, "--version", timeout=30).splitlines()[0],
        "source_sha256": hashlib.sha256(src.read_bytes()).hexdigest(),
        "elf_sha256": hashlib.sha256(data).hexdigest(), "elf_bytes": len(data),
    }


def diagnostic_baseline(dest):
    # The local read-only Git clone pins Wave 29, not the later branch. The
    # only runtime-source additions in this comparison are cfg(test) modules.
    subprocess.run(("git", "clone", "--quiet", "--shared", "--no-checkout",
                    "--config", "core.autocrlf=false", ROOT, dest), check=True, timeout=60)
    subprocess.run(("git", "checkout", "--quiet", "--detach", BASE), cwd=dest, check=True, timeout=60)
    check = subprocess.check_output(("git", "rev-parse", "HEAD"), cwd=dest, text=True).strip()
    require(check == BASE, "baseline checkout is not exact")
    fixtures = dest / HERE.relative_to(ROOT)
    fixtures.mkdir(parents=True)
    for name in TEST_FILES:
        shutil.copyfile(HERE / name, fixtures / name)
    for path, hook in HOOKS.items():
        raw = subprocess.check_output(("git", "show", f"{BASE}:{path}"), cwd=dest)
        file = dest / path
        require(file.read_bytes() == raw, "baseline source bytes differ")
        file.write_bytes(raw + hook)
    return dest


def measure(cwd, pin, elf, mode, win):
    elf_sha = hashlib.sha256(elf.read_bytes()).hexdigest()
    env = dict(os.environ, A64_OWNED_TEX_REDEFINE_ELF=str(elf), A64_OWNED_TEX_REDEFINE_MODE=mode)
    if mode == "baseline":
        env["CARGO_TARGET_DIR"] = str(cwd.parent / "baseline-target")
    cmd = ("cargo", pin, "test", "--offline", "--locked", "--release",
           "--lib", TEST, "--", "--exact", "--ignored", "--nocapture")
    p = subprocess.run(cmd, cwd=cwd, env=env, text=True, encoding="utf-8",
                       timeout=700, stdout=subprocess.PIPE)
    print(p.stdout, end="")
    require(p.returncode == 0, f"{mode} owned regression failed")
    require(hashlib.sha256(elf.read_bytes()).hexdigest() == elf_sha, "guest ELF changed across phases")
    tag = "EGL_WAVE30_PROOF "
    rows = [json.loads(line.removeprefix(tag)) for line in p.stdout.splitlines() if line.startswith(tag)]
    require(len(rows) == 1 and rows[0]["mode"] == mode, "missing exact measured texture proof")
    m = rows[0]
    inst, native, walk, traps = m["dbt"]
    require(inst > traps > 0 and ((native > 0 and 0 <= walk < inst) if win else (native == 0 and walk == inst)),
            "unexpected backend counters")
    require(m["angle_tested"] is False and m["mip_sampling_tested"] is False, "unexpected coverage")
    return m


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
        require(git("rev-parse", "HEAD^") == BASE, "unexpected exact Wave 29 base")
        require(set(git("diff", "--name-only", BASE, revision).splitlines()) == EXPECTED,
                "unreviewed source changes")
        require(not git("status", "--porcelain", "--untracked-files=no"), "dirty tracked checkout")
    with tempfile.TemporaryDirectory(prefix="owned-texture-redefine-") as tmp:
        work = Path(tmp)
        elf, compiled = build(work, pin, a.triple)
        old = diagnostic_baseline(work / "baseline")
        before = measure(old, pin, elf, "baseline", win)
        after = measure(ROOT, pin, elf, "fixed", win)
        require(before["old_id"] != before["new_id"] and after["old_id"] == after["new_id"],
                "expected only the fixed path to retain texture identity")
        require(before["new_lod"] == [-1000.0, 1000.0] and after["new_lod"] == [-2.5, 6.25],
                "exact LOD oracle disagrees")
        require(before["second_fbo_pixels"] == "RRRR" and after["second_fbo_pixels"] == "GGBGGB"
                and after["padded_fbo_pixels"] == "BBGBBG", "FBO pixel oracle disagrees")
        require(after["mip1_after_redefine"] == [255, 0, 0, 255]
                and after["mip1_after_generate"] == [0, 255, 0, 255], "mip image oracle disagrees")
        require(after["invalid"] == [0x502, 0x501], "invalid replacement errors disagree")
        prior = work / "prior.json"
        legacy = run(sys.executable, "-B", WAVE29, "--triple", a.triple, "--out", prior)
        print(legacy, end="")
        prior_state = json.loads(prior.read_text(encoding="utf-8"))
        require(prior_state["tested_commit"] == revision
                and prior_state["wave28_clear_color"]["wave27_legacy_oracle_passed"],
                "missing unchanged Wave 27–29 software regressions")
        a.out.parent.mkdir(parents=True, exist_ok=True)
        with a.out.open("x", encoding="utf-8") as f:
            json.dump({
                "baseline": BASE, "tested_commit": revision, "rust_host": a.triple,
                "compiled_guest": compiled, "wave29_baseline": before, "wave30_fixed": after,
                "unmodified_regressions": prior_state,
            }, f, indent=2)
            f.write("\n")
        print(f"Owned redefinition AArch64 ELF SHA-256: {compiled['elf_sha256']}")


if __name__ == "__main__":
    main()
