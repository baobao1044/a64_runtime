"""Verify the exact owned EGL/GLES software fixture and measure the host backend."""
import argparse
import hashlib
import json
import platform
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BASE = "f2d132d315034b1065d145135126adac650500cf"
HOOK = b'\n#[cfg(test)]\n#[path = "../fixtures/arm_egl_pbuffer/owned_pbuffer.rs"]\nmod owned_pbuffer;\n'
TEST = "bionic_jni_bridge::owned_pbuffer::real_guest_egl_software_asymmetric_readback_and_recreate"
FIXTURE = ROOT / "fixtures/arm_egl_pbuffer"


def require(ok, why):
    if not ok:
        raise SystemExit(why)


def run(*argv, timeout=500):
    r = subprocess.run(argv, cwd=ROOT, check=True, timeout=timeout, stdout=subprocess.PIPE,
                       text=True, encoding="utf-8", errors="strict")
    return r.stdout


def git(*args):
    return subprocess.check_output(("git", *args), cwd=ROOT)


def locate(name):
    for candidate in [name, *(f"{name}-{version}" for version in (23, 22, 21, 20, 19, 18, 17))]:
        if resolved := shutil.which(candidate):
            return resolved
    pinned_runner_path = Path("C:/Program Files/LLVM/bin") / (name + ".exe")
    return str(pinned_runner_path) if platform.system() == "Windows" and pinned_runner_path.is_file() else None


def verify_assembly():
    rust_test = (FIXTURE / "owned_pbuffer.rs").read_text(encoding="utf-8")
    words = re.search(r"const WORDS: \[u32; 18\] = \[(.*?)\];", rust_test, re.S)
    require(words is not None, "missing exact writer instruction list")
    expected = b"".join(int(word, 16).to_bytes(4, "little")
                        for word in re.findall(r"0x[0-9a-f_]+", words[1]))
    require(len(expected) == 72, "wrong owned guest instruction size")
    asm, objcopy = locate("llvm-mc"), locate("llvm-objcopy")
    if not (asm and objcopy):
        return "LLVM assembler utilities not preinstalled", hashlib.sha256(expected).hexdigest()
    with tempfile.TemporaryDirectory() as temp:
        obj = Path(temp) / "batch.o"
        out = Path(temp) / "batch.bin"
        run(asm, "-triple=aarch64-unknown-linux-gnu", "-filetype=obj", str(FIXTURE / "batch.S"),
            "-o", str(obj), timeout=30)
        run(objcopy, "--only-section=.text", "-O", "binary", str(obj), str(out), timeout=30)
        require(out.read_bytes() == expected, "LLVM encoded a different owned AArch64 fixture")
    return "LLVM independently verified all 18 ARM64 instructions", hashlib.sha256(expected).hexdigest()


def main():
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("--triple", choices=("x86_64-pc-windows-msvc", "x86_64-unknown-linux-gnu"), required=True)
    args.add_argument("--out", type=Path, required=True)
    args.add_argument("--verify-commit", action="store_true")
    a = args.parse_args()
    win = a.triple == "x86_64-pc-windows-msvc"
    require(platform.system() == ("Windows" if win else "Linux"), "wrong platform")
    pin = f"+1.100.1-{a.triple}"
    require(f"host: {a.triple}" in run("rustc", pin, "-Vv").splitlines(), "wrong Rust host")
    revision = git("rev-parse", "HEAD").decode().strip()
    if a.verify_commit:
        allowed = {
            ".github/workflows/a64-wave-27-owned-software-egl.yml",
            "docs/OWNED-GUEST-SOFTWARE-EGL.md", "fixtures/arm_egl_pbuffer/batch.S",
            "fixtures/arm_egl_pbuffer/owned_pbuffer.rs", "fixtures/arm_egl_pbuffer/probe.py",
            "src/bionic_jni_bridge.rs",
        }
        changes = set(git("diff", "--name-only", BASE, revision).decode().splitlines())
        require(changes == allowed, "unexpected release-source changes")
        before = git("show", f"{BASE}:src/bionic_jni_bridge.rs")
        after = git("show", "HEAD:src/bionic_jni_bridge.rs")
        require(after == before + HOOK, "production Bionic bridge changed")
        require(not git("status", "--porcelain", "--untracked-files=no").strip(), "dirty checkout")

    asm, arm_sha = verify_assembly()
    owned = ROOT / "fixtures/arm_alloc/libconsumer.so"
    base_elf = git("show", f"{BASE}:fixtures/arm_alloc/libconsumer.so")
    require(owned.read_bytes() == base_elf, "bootstrap ELF differs from Wave 23")
    cargo = ("cargo", pin, "test", "--offline", "--locked", "--release")
    trace = run(*cargo, "--lib", TEST, "--", "--exact", "--nocapture")
    print(trace, end="")
    start = "EGL_WAVE27_PROOF "
    rows = [json.loads(line.removeprefix(start)) for line in trace.splitlines() if line.startswith(start)]
    require(len(rows) == 1, "missing measured ARM64 proof")
    proof = rows[0]
    expected = {
        "backend": "software", "a_rows": "RRRRR|KGGKW|BBBBB",
        "invalid_preserved_rows": "RRRRR|KGGKW|BBBBB", "new_surface_rows": "KKK|KKK",
        "b_rows": "BWB|BWG", "guest_instructions": 821, "trap_calls": 63,
        "modeled_swaps": 2, "checked_readback_guards": True,
        "angle_tested": False, "visible_window": False, "android_tested": False,
    }
    require(all(proof.get(k) == v for k, v in expected.items()), "independent modeled RGBA oracle differs")
    if win:
        require(proof["native_entries"] > 0 and proof["interpreter_steps"] == 0,
                "expected all measured guest instructions to retire through Win64 JIT")
    else:
        require(proof["native_entries"] == 0 and proof["interpreter_steps"] == 821,
                "Linux reference counts differ")
    for target, name in [
        ("stage2b_native_bionic", "wave14_egl_gles_trap_wiring_and_ahardwarebuffer"),
        ("r3_dbt_dynlink_jni", "guest_gles_bridge_renders_and_reads_back_rgba8_pixels_and_enforces_bounds"),
    ]:
        legacy = run(*cargo, "--test", target, name, "--", "--exact")
        print(legacy, end="")
        require("test result: ok. 1 passed; 0 failed" in legacy, "missing scoped legacy software EGL/GLES control")
    a.out.parent.mkdir(parents=True, exist_ok=True)
    with a.out.open("x", encoding="utf-8") as f:
        json.dump({
            "runtime_base": BASE, "tested_commit": revision, "rust_host": a.triple,
            "guest_words_sha256": arm_sha, "assembly_comparison": asm,
            "source_assembly_sha256": hashlib.sha256((FIXTURE / "batch.S").read_bytes()).hexdigest(),
            "owned_bootstrap_elf_sha256": hashlib.sha256(base_elf).hexdigest(),
            "observed": proof,
        }, f, indent=2)
        f.write("\n")


if __name__ == "__main__":
    main()
