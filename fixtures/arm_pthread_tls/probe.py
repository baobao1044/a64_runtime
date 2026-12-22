"""Run Wave 22 on the repository's two first-party AArch64 ELF fixtures."""
import argparse
import json
import platform
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BASE = "4e855efd76432309dbb83f0f62297b4ab243a7b9"
ALLOWED = {
    ".github/workflows/a64-wave-22-owned-pthread-tls.yml",
    "docs/OWNED-COOPERATIVE-PTHREAD-TLS.md",
    "fixtures/arm_pthread_tls/probe.py",
    "src/bionic_jni_bridge.rs", "src/elf_dynlink.rs", "src/guest_mem.rs",
    "tests/r3_dbt_dynlink_jni.rs",
}


def run(*argv):
    data = subprocess.run(
        argv, cwd=ROOT, stdout=subprocess.PIPE, timeout=480,
        text=True, encoding="utf-8", errors="replace",
    )
    print(data.stdout, end="")
    if data.returncode:
        raise SystemExit(data.returncode)
    return data.stdout


def require(ok, reason):
    if not ok:
        raise SystemExit(reason)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--triple", choices=("x86_64-pc-windows-msvc", "x86_64-unknown-linux-gnu"), required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--verify-commit", action="store_true")
    args = parser.parse_args()
    native = args.triple.endswith("windows-msvc")
    require(platform.system() == ("Windows" if native else "Linux"), "unexpected host")
    pin = f"+1.100.1-{args.triple}"
    require(f"host: {args.triple}" in run("rustc", pin, "-Vv").splitlines(), "wrong Rust host target")
    head = run("git", "rev-parse", "HEAD").strip()
    if args.verify_commit:
        diff = set(run("git", "diff", "--name-only", BASE, head, "--").splitlines())
        require(diff == ALLOWED, "unexpected files changed from Wave 21")
        require(not run("git", "status", "--porcelain", "--untracked-files=no").strip(), "dirty tracked checkout")

    cargo = ("cargo", pin, "test", "--offline", "--locked", "--release")
    counters = run(*cargo, "--lib", "cooperative_child_tls_backend_and_cleanup", "--", "--nocapture")
    native_data = re.findall(r"^TLS_WAVE22_BACKEND retired=(\d+) native_entries=(\d+) interpreter_steps=(\d+) "
                             r"child_initial=10 parent_after=41 budget_cleanup=true join_reclaimed=true exhaustion_eagain=true$",
                             counters, re.M)
    require(len(native_data) == 1, "missing scoped backend evidence")
    retired, entries, fallback = map(int, native_data[0])
    require(retired == 7, "wrong create and child instructions")
    if native:
        require(entries >= 2 and fallback == 0, "Windows did not enter native blocks for create and child")
    else:
        require((entries, fallback) == (0, 7), "Linux portable instruction counters changed")

    output = run(*cargo, "--test", "r3_dbt_dynlink_jni",
                 "cooperative_guest_pthreads_get_fresh_elf_tls_and_preserve_parent", "--", "--nocapture")
    prefix = "TLS_WAVE22_GUEST "
    traces = [json.loads(line.removeprefix(prefix)) for line in output.splitlines() if line.startswith(prefix)]
    require(len(traces) == 1, "missing measured sibling/nested guest evidence")
    trace = traces[0]
    require(trace["parent"] == [17, 161] and trace["siblings"] == [[34, 178], [51, 195]]
            and trace["nested_inner_outer"] == [[85, 229], [68, 212]]
            and trace["distinct_child_tps"] == 4
            and trace["mapped_bytes_restored"] and trace["parent_tids_restored"],
            "incorrect owned pthread outcome")
    require(all(row > 0 for row in trace["sibling_instructions"]) and trace["nested_instructions"] > 0,
            "no counted AArch64 instructions for guest behavior")

    loader = run(*cargo, "--lib", "elf_dynlink::tests")
    legacy = run(*cargo, "--test", "stage2b_native_bionic",
                 "pthread_create_join_detach_self_equal_and_limits", "--", "--exact")
    context = run(*cargo, "--lib", "tls_exec::owned_tls_contexts::owned_two_context_pt_tls_switches",
                  "--", "--exact")
    require("test result: ok. 4 passed; 0 failed" in loader, "missing ELF loader controls")
    require(all("test result: ok. 1 passed; 0 failed" in r for r in (legacy, context)),
            "missing legacy pthread/context control")

    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("x", encoding="utf-8") as f:
        json.dump({
            "wave21_base": BASE, "commit": head, "host_rust": args.triple,
            "backend_check": {
                "scope": "one actual pthread_create and child AArch64 PT_TLS-read leaf",
                "retired": retired, "native_entries": entries, "interpreter_steps": fallback,
                "child_initial": 10, "parent_after": 41,
                "budget_cleanup": True, "join_reclaimed": True, "exhaustion_eagain": True,
            },
            "sibling_nested_guest": trace,
            "scheduler": "existing synchronous guest call; no parallel scheduling",
            "pthread_key_tsd_tested": False, "android_tested": False,
        }, f, indent=2)
        f.write("\n")


if __name__ == "__main__":
    main()
