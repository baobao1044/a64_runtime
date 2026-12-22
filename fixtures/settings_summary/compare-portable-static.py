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
COMPARISONS = {
    "wave4-static": (WAVE1, OLD_STOP, NEXT_STOP),
    "wave5-intent": (
        "b522f9d481e935bddda897e408a1f9f34b3ed3f0",
        NEXT_STOP,
        "unsupported portable Intent return prototype",
    ),
    "wave6-launch-intent": (
        "d1ab1945b75c9bf11e1e5e6d958bae1a6586d6e8",
        "unsupported portable Intent return prototype",
        "unsupported portable reference return prototype",
    ),
    "wave7-string-builder": (
        "9a663f5ac30bfcc17a54a0052028138feb81b314",
        "unsupported portable reference return prototype",
        "unsupported portable parameter type",
    ),
    "wave8-explicit-intent": (
        "8d02553d188f8c735483fda89e82b17314c6c7bc",
        "unsupported portable parameter type",
        "unsupported portable Intent parameter prototype",
    ),
    "wave9-start-activity": (
        "6a718c5159b1662d52094e2d44bc840246e17f96",
        "unsupported portable Intent parameter prototype",
        "unsupported portable method name or constructor signature",
    ),
    "wave10-linear-layout": (
        "01167ff1895fa5bcc493e6dcaef6873df9dc755d",
        "unsupported portable method name or constructor signature",
        "unsupported framework view reference",
    ),
    "wave11-text-resource": (
        "92996cedc8f46cf7bb01d8de8f5dea5904109f1a",
        "unsupported framework view reference",
        "unsupported portable text method reference",
    ),
    "wave12-integer-string": (
        "a9bc49c8443ba0500ffb302c1769f6cea423c11b",
        "unsupported portable text method reference",
        "Link(UnresolvedField",
    ),
    "wave13-text-view-field": (
        "7c5b6def1a99f9e99ec73e708a3cb632ced90749",
        "Link(UnresolvedField",
        "LinearLayout root rendering is not supported",
    ),
}


def sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def require_apk(apk: Path) -> None:
    if apk.stat().st_size != APK_LEN or sha256(apk) != APK_PIN:
        raise SystemExit("Downloaded owned APK does not match the original size and digest.")


def observed(checkout: Path, revision: str, apk: Path, prior_stop: str) -> dict:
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
    elif run.returncode != 0 and not stdout and "portable text link:" in stderr and prior_stop in stderr:
        outcome = "original-compatibility-stop"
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


def require_text_view_field(result: dict) -> None:
    # Match the linker-reported field, not any unrelated UnresolvedField.
    diagnostic = result["stderr"].replace(r'\"', '"')
    field = (
        'UnresolvedField { owner: "Lexample/settingssummary/SettingsActivity;", '
        'name: "value", ty: "Landroid/widget/TextView;" }'
    )
    if field not in diagnostic:
        raise SystemExit("The comparison did not report the expected TextView instance field.")


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--before", type=Path, required=True)
    p.add_argument("--after", type=Path, required=True)
    p.add_argument("--after-commit", required=True)
    p.add_argument("--fixture", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--comparison", choices=COMPARISONS, default="wave4-static")
    args = p.parse_args()
    before_commit, prior_stop, next_stop = COMPARISONS[args.comparison]
    if not re.fullmatch(r"[0-9a-f]{40}", args.after_commit) or args.after_commit == before_commit:
        raise SystemExit("Candidate must be a distinct full commit ID.")
    fixture = args.fixture.resolve(strict=True)
    apk = fixture / "settings-summary.apk"
    if sorted(path.name for path in fixture.glob("*.apk")) != [apk.name]:
        raise SystemExit("Expected exactly one original pinned APK.")
    if (fixture / "SHA256SUMS").read_text(encoding="utf-8").splitlines() != [f"{APK_PIN}  {apk.name}"]:
        raise SystemExit("Artifact manifest does not match the original pin.")

    before = observed(args.before, before_commit, apk, prior_stop)
    after = observed(args.after, args.after_commit, apk, prior_stop)
    evidence = {
        "comparison": args.comparison,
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
    if before["outcome"] != "original-compatibility-stop":
        raise SystemExit("The preserved baseline stop did not reproduce.")
    if args.comparison == "wave13-text-view-field":
        require_text_view_field(before)
    if after["outcome"] == "boot-only":
        return
    if after["outcome"] != "ordinary-compatibility-stop" or next_stop not in after["stderr"]:
        raise SystemExit("The candidate did not reach the expected next ordinary DEX check.")
    if args.comparison == "wave12-integer-string":
        require_text_view_field(after)


if __name__ == "__main__":
    main()
