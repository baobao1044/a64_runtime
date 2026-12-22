"""Compare the same owned signed APK before/after a fail-closed DEX diagnostic."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys

BASE = "cc5757580b562af9785b82ac7fd7a0374420b680"
BASE_TREE = "046da103d82e05b10a3110993b1843e125af9ede"
APK = "garden-tally.apk"
PIN = "318c1676de905f9330d3c27368bef230c40b6601dff1a34a8a484d0caf8de0f6"
APK_SIZE = 28198
EXPECTED = {
    "wave54": 'Error: "portable text link: Dex(DexError(\\"unsupported portable DEX type\\"))"',
    "wave58": 'Error: "portable text link: UnsupportedDexType { ordinal: 2, type_id: 0, primitive: Some(\\"F\\") }"',
}


def check(condition, error):
    if not condition:
        raise ValueError(error)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def git(root, *args):
    return subprocess.check_output(("git", "-C", str(root), *args), text=True, timeout=20).strip()


def worker(root):
    return root / "target" / "release" / "a64_runtime.exe"


def observe(root, label, apk):
    exe = worker(root)
    p = subprocess.run([str(exe), "apk-portable-input-verified", str(apk), PIN],
                       cwd=root, stdin=subprocess.DEVNULL, capture_output=True, timeout=15)
    # Never save a raw frame, live handle, or unrecognized stderr in CI evidence.
    diagnostic_seen = p.stderr.decode("utf-8", errors="replace").strip() == EXPECTED[label]
    return {"revision": git(root, "rev-parse", "HEAD"), "exe_sha256": sha(exe),
            "exit": p.returncode, "stdout_bytes": len(p.stdout),
            "exact_diagnostic": EXPECTED[label] if diagnostic_seen else None,
            "passes": p.returncode == 1 and not p.stdout and diagnostic_seen}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for label in ("base", "candidate", "apk", "out"):
        p.add_argument(f"--{label}", required=True, type=Path)
    a = p.parse_args()
    base, candidate, apk, out = [i.resolve() for i in (a.base, a.candidate, a.apk, a.out)]
    check(sys.platform == "win32" and struct.calcsize("P") == 8, "requires Windows x64")
    check(git(base, "rev-parse", "HEAD") == BASE and git(base, "rev-parse", "HEAD^{tree}") == BASE_TREE
          and git(candidate, "rev-parse", "HEAD^") == BASE and base != candidate,
          "comparison requires the exact Wave 54 parent and its separate diagnostic-only child")
    check(all(not git(root, "status", "--porcelain", "--untracked-files=no") for root in (base, candidate)),
          "one runtime had tracked changes")
    runtime_diff = git(candidate, "diff", "--name-only", BASE, "HEAD", "--", "src").splitlines()
    check(runtime_diff == ["src/dex.rs", "src/portable_dex_vm.rs"], "unexpected candidate runtime paths")
    check(apk.name == APK and apk.stat().st_size == APK_SIZE and sha(apk) == PIN
          and (apk.parent / "SHA256SUMS").read_text(encoding="ascii").splitlines() == [f"{PIN}  {APK}"],
          "the same unchanged frozen Wave 57 APK is required")
    baseline, candidate_run = observe(base, "wave54", apk), observe(candidate, "wave58", apk)
    evidence = {"fixture_artifact": 17521135330, "fixture_run": 50995929153, "apk_bytes": APK_SIZE,
                "apk_sha256": PIN, "immutable_apk_after": sha(apk) == PIN, "baseline": baseline,
                "candidate": candidate_run,
                "same_original_apk_still_rejected_before_frame": baseline["passes"] and candidate_run["passes"],
                "visible_gui": False, "android_device": False}
    with out.open("x", encoding="utf-8") as f:
        json.dump(evidence, f, indent=2)
        f.write("\n")
    print(json.dumps(evidence))
    check(evidence["immutable_apk_after"] and baseline["passes"] and candidate_run["passes"],
          "exact stop, exit or frame count differed; no support claimed")


if __name__ == "__main__":
    main()
