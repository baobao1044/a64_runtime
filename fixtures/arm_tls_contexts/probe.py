"""Wave 21 runner for the checked-in pair of owned PT_TLS ELF artifacts."""
import argparse
import hashlib
import json
import platform
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BASE = "f5b48c5941ed784f7ba502e580c5e4ef41696bca"
PINS = {
    "tls42": "00ef25b4f223df507d9ca7b8e73587a4ff74f0aa18f4eeab084c7f0aa6d94ec3",
    "tls99": "33768380526e74bb96ed0306468b02b7adb02cb77a43c6da6beec5d041c8b613",
}
TEST_HOOK = b'\n#[cfg(test)]\n#[path = "../fixtures/arm_tls_contexts/owned_tls_contexts.rs"]\nmod owned_tls_contexts;\n'


def require(ok, reason):
    if not ok:
        raise SystemExit(reason)


def run(*argv, limit=420):
    return subprocess.run(
        argv, cwd=ROOT, check=True, stdout=subprocess.PIPE,
        timeout=limit, text=True, encoding="utf-8", errors="replace",
    ).stdout


def fixture_digests():
    return {
        name: hashlib.sha256((ROOT / "fixtures" / "arm_pt_tls" / f"{name}.elf").read_bytes()).hexdigest()
        for name in PINS
    }


def assembly_oracle():
    names = ("llvm-mc", "llvm-mc-20", "llvm-mc-19", "llvm-mc-18", "llvm-mc-17", "llvm-mc-16")
    tool = next((found for name in names if (found := shutil.which(name)) is not None), None)
    if tool is None:
        return "not_preinstalled"
    source = ROOT / "fixtures" / "arm_tls_contexts" / "update.S"
    rust = source.with_name("owned_tls_contexts.rs").read_text(encoding="utf-8")
    window = re.search(r"const WRITE_WORDS: \[u32; 10\] = \[(.*?)\];", rust, re.S)
    require(window is not None, "missing exact ten-word writer")
    words = [int(w, 16) for w in re.findall(r"0x[0-9a-f_]+", window[1])]
    encoded = run(tool, "-triple=aarch64-unknown-linux-gnu", "-show-encoding", str(source), limit=30)
    groups = re.findall(r"encoding:\s*\[([0-9a-fx,\s]+)\]", encoded)
    emitted = [
        int.from_bytes(bytes(int(byte.strip(), 16) for byte in block.split(",")), "little")
        for block in groups
    ]
    require(emitted == words and len(words) == 10, "owned assembly bytes differ from test writer words")
    return "llvm_mc_exact_10_words"


def expected(row, native):
    fixture = row["fixture"]
    seed = {"tls42": 42, "tls99": 99}.get(fixture)
    require(seed is not None, "unexpected ELF")
    fresh = [seed, 0]
    changed_a = [seed + 5, 101]
    changed_b = [seed + 9, 202]
    require(row["initial"] == [fresh, fresh], "wrong TLS initialization")
    require(row["before_either_resumes"] == [fresh, fresh], "TLS wrote before guest resume")
    require(row["after_b_resumes"] == [fresh, changed_b], "B's guest stores affected A")
    require(row["after_a_resumes"] == [changed_a, changed_b], "A's guest stores affected B")
    require(row["cold"] == fresh, "cold TLS initialization was not restored")
    require(row["retired"] == [20, 90] and row["pthread_tested"] is False, "wrong test contract")
    if native:
        require(all(value > 0 for value in row["native_entries"]) and row["interpreter_steps"] == [0, 0],
                "Windows proof used the interpreter or missed native entry")
    else:
        require(row["native_entries"] == [0, 0] and row["interpreter_steps"] == [20, 90],
                "Linux portable counts did not match")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--triple", choices=("x86_64-pc-windows-msvc", "x86_64-unknown-linux-gnu"), required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--verify-checkout", action="store_true",
                        help="require committed CI changes to be test-only relative to the pinned base")
    args = parser.parse_args()
    native = args.triple == "x86_64-pc-windows-msvc"
    expected_os = "Windows" if native else "Linux"
    require(platform.system() == expected_os, "unexpected host platform")
    pin = f"+1.100.1-{args.triple}"
    host = run("rustc", pin, "-Vv")
    require(f"host: {args.triple}" in host.splitlines(), "unexpected Rust host triple")
    print(host, end="")

    if args.verify_checkout:
        allowed = {"src/tls_exec.rs", "docs/OWNED-PT-TLS-CONTEXTS.md",
                   ".github/workflows/a64-wave-21-owned-tls-contexts.yml"}
        changes = run("git", "diff", "--name-only", BASE, "HEAD", "--").splitlines()
        require(bool(changes) and all(p in allowed or p.startswith("fixtures/arm_tls_contexts/") for p in changes),
                "checkout extends beyond the new owned test/doc scope")
        original = run("git", "show", f"{BASE}:src/tls_exec.rs").encode()
        test_only = run("git", "show", "HEAD:src/tls_exec.rs").encode()
        require(test_only == original + TEST_HOOK, "production TLS implementation differs from Wave 16")
        require(not run("git", "status", "--porcelain", "--untracked-files=no").strip(), "tracked checkout is dirty")

    require(fixture_digests() == PINS, "immutable original ELF pin mismatch")
    assembly = assembly_oracle()
    rust = ("cargo", pin, "test", "--offline", "--locked", "--release")
    output = run(*rust, "--lib", "owned_two_context_pt_tls_switches", "--", "--nocapture")
    print(output, end="")
    prefix = "TLS_WAVE21_EVIDENCE "
    rows = [json.loads(line.removeprefix(prefix)) for line in output.splitlines() if line.startswith(prefix)]
    require([row["fixture"] for row in rows] == ["tls42", "tls99"], "missing two measured TLS traces")
    for row in rows:
        expected(row, native)

    # Independent legacy coverage: static ELF readers; guest_tls word width;
    # the actual synchronous bridge child runs and joins, not TLS isolation.
    static_elf = run(*rust, "--lib", "tls_exec::tests")
    print(static_elf, end="")
    guest_tls = run(*rust, "--test", "guest_tls")
    print(guest_tls, end="")
    pthread = run(*rust, "--test", "stage2b_native_bionic",
                  "pthread_create_join_detach_self_equal_and_limits", "--", "--exact")
    print(pthread, end="")
    verify_path = ROOT / "fixtures" / "arm_pt_tls" / "verify.py"
    op = run(sys.executable, "-B", str(verify_path), limit=40)
    print(op, end="")
    require("PASS: real C STT_TLS" in op, "expected original ELF metadata oracle")
    require(all(f"test result: ok. {n} passed; 0 failed" in attempt
                for attempt, n in ((static_elf, 6), (guest_tls, 3), (pthread, 1))),
            "missing expected legacy test counts")
    require(fixture_digests() == PINS, "original ELF changed")

    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("x", encoding="utf-8") as handle:
        json.dump({
            "runtime_base": BASE, "head": run("git", "rev-parse", "HEAD").strip(),
            "host_rust": args.triple, "backend": "win64_native" if native else "reference_interpreter",
            "input_elf_sha256": PINS, "writer_assembly_check": assembly,
            "traces": rows, "baseline_pthread_scope": "synchronous_child_execute_and_join_only",
            "guest_pthread_tls_isolation_qualified": False, "android_tested": False,
        }, handle, indent=2)
        handle.write("\n")


if __name__ == "__main__":
    main()
