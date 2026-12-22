"""Assert that the combined candidate retains both tested upstream trees."""
import argparse
import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RUNTIME = "8c1e591fbbe3ebbd6a0e491f04abf5eccdb7675c"
FRONTEND = "ace666b60f70e4eea77642e896e25305b3474c23"
FRONTEND_CI = ".github/workflows/a64-wave-18-desktop-settings.yml"
WAVE23_ONLY = {
    ".github/workflows/a64-wave-23-integration-candidate.yml",
    "docs/WAVE-23-INTEGRATION-CANDIDATE.md",
    "scripts/verify-wave23-candidate.py",
}


def git(*args):
    return subprocess.check_output(("git", *args), cwd=ROOT, text=True).strip()


def require(ok, what):
    if not ok:
        raise SystemExit(what)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    head = git("rev-parse", "HEAD")
    require(git("show", "-s", "--format=%P", head).split() == [RUNTIME, FRONTEND],
            "integration commit does not have the reviewed exact parents")
    require(not git("status", "--porcelain", "--untracked-files=no"), "tracked checkout is dirty")
    changed = set(git("diff", "--name-only", RUNTIME, head, "--").splitlines())
    require(changed - {p for p in changed if p.startswith("runtime_frontend/")} ==
            WAVE23_ONLY | {FRONTEND_CI}, "unexpected difference from Wave 22")
    require(not git("diff", "--name-only", FRONTEND, head, "--", "runtime_frontend", FRONTEND_CI),
            "Wave 18 frontend differs")
    require(not git("diff", "--name-only", RUNTIME, head, "--", "src", "tests", "fixtures",
                    "Cargo.toml", "Cargo.lock"), "Wave 22 runtime or test assets differ")
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("x", encoding="utf-8") as f:
        json.dump({
            "integration_commit": head,
            "wave22_runtime": RUNTIME,
            "wave18_frontend": FRONTEND,
            "runtime_and_frontend_match_upstreams": True,
        }, f, indent=2)
        f.write("\n")


if __name__ == "__main__":
    main()
