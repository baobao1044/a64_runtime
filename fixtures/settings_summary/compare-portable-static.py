"""Compare immutable owned APK bytes on two Windows portable input runtimes."""
import argparse
import hashlib
import json
import re
import subprocess
from pathlib import Path

WAVE1 = "5bb0e33fa3bd4a0e621c8bd265fa2a4ca77c82a9"
APK_PIN = "0aaed041ef79486c8eb000faa1540dcb685ac2dc7012af878cbc4190ec415dd9"
APK_LEN = 10359
BOOT_FUEL = 1024
OLD_STOP = "unsupported portable class flags, interfaces or static values"
NEXT_STOP = "unsupported portable parameter type"


def sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def require_apk(apk: Path) -> None:
    if apk.stat().st_size != APK_LEN or sha256(apk) != APK_PIN:
        raise SystemExit("Downloaded owned APK does not match the original size and digest.")


def observed(checkout: Path, revision: str, apk: Path) -> dict:
    checkout = checkout.resolve(strict=True)
    actual = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=checkout, text=True).strip()
    if actual != revision:
        raise SystemExit("Runtime checkout does not match the expected commit.")
    subprocess.run(["git", "diff", "--quiet", "HEAD", "--"], cwd=checkout, check=True)
    exe = checkout / "target/release/a64_runtime.exe"
    executable_pin = sha256(exe)
    require_apk(apk)
    try:
        run = subprocess.run(
            [str(exe), "apk-portable-input-verified", str(apk), APK_PIN, str(BOOT_FUEL)],
            cwd=checkout,
            input=b"CLOSE\n",
            capture_output=True,
            timeout=30,
        )
    finally:
        require_apk(apk)
    stdout = run.stdout.decode("utf-8", errors="replace")
    stderr = run.stderr.decode("utf-8", errors="replace").strip()
    frame = re.fullmatch(
        rb"FRAME boot [0-9a-f]{72} ([0-9]+) ([0-9]+)\n(.*)CLOSED\n",
        run.stdout,
        flags=re.DOTALL,
    )
    if run.returncode == 0 and not stderr and frame and int(frame[2]) == len(frame[3]):
        outcome = "boot-only"
        stdout = re.sub(r"(?m)^(FRAME boot )([0-9a-f]{72}) ", r"\1[redacted] ", stdout)
    elif run.returncode != 0 and not stdout and "portable text link:" in stderr and OLD_STOP in stderr:
        outcome = "original-static-values-stop"
    elif run.returncode != 0 and not stdout and any(
        marker in stderr for marker in ("portable text link:", "portable input boot:")
    ):
        outcome = "ordinary-compatibility-stop"
    elif run.returncode != 0 and not stdout and "signature verification:" in stderr:
        outcome = "admission-stop"
    else:
        outcome = "unexpected-runtime-result"
    return {
        "runtime_commit": actual,
        "runtime_exe_sha256": executable_pin,
        "exit_code": run.returncode,
        "outcome": outcome,
        "stdout": stdout,
        "stderr": stderr,
    }


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--before", type=Path, required=True)
    p.add_argument("--after", type=Path, required=True)
    p.add_argument("--after-commit", required=True)
    p.add_argument("--fixture", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    args = p.parse_args()
    if not re.fullmatch(r"[0-9a-f]{40}", args.after_commit) or args.after_commit == WAVE1:
        raise SystemExit("Candidate must be a distinct full commit ID.")
    fixture = args.fixture.resolve(strict=True)
    apk = fixture / "settings-summary.apk"
    if sorted(path.name for path in fixture.glob("*.apk")) != [apk.name]:
        raise SystemExit("Expected exactly one original pinned APK.")
    if (fixture / "SHA256SUMS").read_text(encoding="utf-8").splitlines() != [f"{APK_PIN}  {apk.name}"]:
        raise SystemExit("Artifact manifest does not match the original pin.")

    before = observed(args.before, WAVE1, apk)
    after = observed(args.after, args.after_commit, apk)
    evidence = {
        "artifact": {"run_id": 50858470631, "artifact_id": 17462832469},
        "apk_sha256": APK_PIN,
        "apk_bytes": APK_LEN,
        "apk_verified_unchanged_before_and_after_each_run": True,
        "command": "apk-portable-input-verified",
        "boot_fuel": BOOT_FUEL,
        "before": before,
        "after": after,
        "interactions_run": [],
        "android_device_run": False,
    }
    args.out.mkdir(parents=True, exist_ok=False)
    rendered = json.dumps(evidence, indent=2, ensure_ascii=False) + "\n"
    (args.out / "comparison.json").write_text(rendered, encoding="utf-8")
    print(rendered, end="")
    if before["outcome"] != "original-static-values-stop":
        raise SystemExit("The preserved Wave 1 stop did not reproduce.")
    if after["outcome"] == "boot-only":
        return
    if after["outcome"] != "ordinary-compatibility-stop" or NEXT_STOP not in after["stderr"]:
        raise SystemExit("The candidate did not reach the expected next ordinary DEX check.")


if __name__ == "__main__":
    main()
