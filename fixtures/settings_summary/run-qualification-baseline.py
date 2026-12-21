"""Run the unchanged owned Wave 1 input gate on a separately pinned APK."""
import argparse
import hashlib
import json
import re
import subprocess
from pathlib import Path

WAVE_1 = "5bb0e33fa3bd4a0e621c8bd265fa2a4ca77c82a9"
FUEL = 1024
LIMIT = 2 * 1024 * 1024


def sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--wave1", type=Path, required=True)
    parser.add_argument("--fixture", type=Path, required=True)
    parser.add_argument("--expected-sha256", required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()

    checkout = args.wave1.resolve(strict=True)
    fixture = args.fixture.resolve(strict=True)
    apk = fixture / "settings-summary.apk"
    pin = args.expected_sha256
    pins = (fixture / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
    if not re.fullmatch(r"[0-9a-f]{64}", pin) or pins != [f"{pin}  settings-summary.apk"]:
        raise SystemExit("Downloaded manifest differs from the independent build job pin.")
    size = apk.stat().st_size
    if not 0 < size <= LIMIT or sha256(apk) != pin:
        raise SystemExit("Downloaded APK differs from the pinned fixture.")
    actual_head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=checkout, text=True).strip()
    if actual_head != WAVE_1:
        raise SystemExit("Runtime checkout is not the pinned Wave 1 revision.")
    subprocess.run(["git", "diff", "--quiet", "HEAD", "--"], cwd=checkout, check=True)
    exe = checkout / "target/release/a64_runtime.exe"
    exe_sha = sha256(exe)
    try:
        run = subprocess.run(
            [str(exe), "apk-portable-input-verified", str(apk), pin, str(FUEL)],
            cwd=checkout,
            input=b"CLOSE\n",
            capture_output=True,
            timeout=30,
        )
    finally:
        if sha256(apk) != pin:
            raise SystemExit("The APK bytes changed during the runtime attempt.")
    stdout = run.stdout.decode("utf-8", errors="replace")
    stderr = run.stderr.decode("utf-8", errors="replace").strip()
    boot = re.fullmatch(
        rb"FRAME boot [0-9a-f]{72} ([0-9]+) ([0-9]+)\n(.*)CLOSED\n",
        run.stdout,
        flags=re.DOTALL,
    )
    if run.returncode == 0 and not stderr and boot and int(boot[2]) == len(boot[3]):
        outcome = "boot-only"
        stdout = re.sub(r"(?m)^(FRAME boot )([0-9a-f]{72}) ", r"\1[redacted] ", stdout)
    elif not stdout and run.returncode != 0 and any(
        marker in stderr for marker in ("portable text link:", "portable input boot:")
    ):
        outcome = "ordinary-compatibility-stop"
    elif not stdout and run.returncode != 0 and "signature verification:" in stderr:
        outcome = "admission-stop"
    else:
        outcome = "unexpected-runtime-result"

    result = {
        "apk_sha256": pin,
        "apk_bytes": size,
        "apk_unchanged_after_run": True,
        "runtime_commit": actual_head,
        "runtime_exe_sha256": exe_sha,
        "command": "apk-portable-input-verified",
        "boot_fuel": FUEL,
        "exit_code": run.returncode,
        "outcome": outcome,
        "stdout": stdout,
        "stderr": stderr,
        "interactions_run": [],
        "android_device_run": False,
    }
    args.out.mkdir(parents=True, exist_ok=False)
    evidence = json.dumps(result, indent=2, ensure_ascii=False) + "\n"
    (args.out / "baseline.json").write_text(evidence, encoding="utf-8")
    print(evidence, end="")
    if outcome not in {"boot-only", "ordinary-compatibility-stop"}:
        raise SystemExit("The signed owned fixture did not reach an interpretable ordinary baseline.")


if __name__ == "__main__":
    main()
