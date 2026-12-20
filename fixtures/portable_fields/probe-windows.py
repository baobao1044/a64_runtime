"""Reproduce 7P's two public owned Windows fixtures; not the independent blind test."""
import argparse
import hashlib
import json
import re
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
RUNTIME = ROOT / "target/release/a64_runtime.exe"
FIELD = "apk-run-dex-fields-verified"
LIFECYCLE = "apk-run-dex-activity-verified"
PINS = {
    "portable-fields-alpha-v2.apk": "e412bb30e08d207284074c985d2d39ec48b4e3e1da5f38e3bed235b4e1f9e646",
    "portable-fields-activity-v2.apk": "48a60c07e9f9eea35118a279e82afb2350bc2a460f7576e935feabd48c297ac4",
}


def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def run(command, apk, *args):
    r = subprocess.run(
        [RUNTIME, command, apk, *map(str, args)],
        cwd=ROOT, stdin=subprocess.DEVNULL, capture_output=True, timeout=12, shell=False,
    )
    if len(r.stdout) + len(r.stderr) > 32_768:
        raise ValueError("worker exceeded proof output bound")
    return r.returncode, r.stdout.decode("utf-8"), r.stderr.decode("utf-8")


def positive(command, apk, expected, *args):
    code, out, err = run(command, apk, *args)
    lines = out.splitlines()
    last = re.fullmatch(r"value=(-?\d+) steps=(\d+)", lines[-1]) if lines else None
    if code or err or not last or int(last[1]) != expected:
        raise AssertionError((command, args, code, out, err, expected))
    if not all(line.startswith("dispatch kind=") for line in lines[:-1]):
        raise AssertionError("unexpected trace line")
    return {"value": int(last[1]), "steps": int(last[2]), "trace": lines[:-1]}


def rejected(command, apk, needle, *args):
    code, out, err = run(command, apk, *args)
    if not code or out or needle not in err:
        raise AssertionError((command, args, needle, code, out, err))
    return {"exited_nonzero": True, "no_partial_stdout": True, "diagnostic": needle}


def main(save):
    for file, expected in PINS.items():
        if sha(HERE / file) != expected:
            raise AssertionError(f"owned artifact changed: {file}")
    before = sha(RUNTIME)
    values = (HERE / "jvm-oracle.txt").read_text(encoding="utf-8").splitlines()
    stub = [s for s in values if s.startswith("OpenJDK test-only stubs")]
    wanted = [tuple(map(int, s.split())) for s in values if re.fullmatch(r"-?\d+\s+-?\d+", s)]
    if len(wanted) != 7 or len(stub) != 1 or "before=0 after=21 repeated=21 untouched=0" not in stub[0]:
        raise AssertionError("JVM fixture oracle changed")

    alpha = HERE / "portable-fields-alpha-v2.apk"
    activity = HERE / "portable-fields-activity-v2.apk"
    checked = [{"input": x, **positive(FIELD, alpha, answer, x)} for x, answer in wanted]
    launched = positive(LIFECYCLE, activity, 21)
    trace = "\n".join(launched["trace"])
    for token in ("LedgerScreen;::onCreate", "Landroid/app/Activity;::<init>", "Factor;::calculate", "Boost;::calculate"):
        if token not in trace:
            raise AssertionError((token, trace))
    if positive(LIFECYCLE, activity, 21, launched["steps"]) != launched:
        raise AssertionError("exact budget changed activity trace")
    if positive(FIELD, alpha, checked[-1]["value"], checked[-1]["input"], checked[-1]["steps"])["steps"] != checked[-1]["steps"]:
        raise AssertionError("exact field budget changed")
    negatives = [
        rejected(FIELD, alpha, "Fuel", 5, 1),
        rejected(LIFECYCLE, activity, "Fuel", launched["steps"] - 1),
        rejected(FIELD, alpha, "Fuel", checked[-1]["input"], checked[-1]["steps"] - 1),
        rejected(LIFECYCLE, alpha, "authorized byte pin"),
        rejected(LIFECYCLE, HERE / "portable-fields-activity.apk", "signature verification"),
        rejected(FIELD, HERE / "portable-fields-alpha.apk", "signature verification", 0),
    ]
    with tempfile.TemporaryDirectory(prefix="a64-7p-owned-signed-proof-") as temp:
        for command, apk, args in [(FIELD, alpha, (0,)), (LIFECYCLE, activity, ())]:
            mutant = Path(temp) / "controlled-integrity-negative.apk"
            b = bytearray(apk.read_bytes())
            pos = b.index(b"dex\n035\0") + 24
            b[pos] ^= 1
            mutant.write_bytes(b)
            negatives.append(rejected(command, mutant, "signature verification", *args))
    if sha(RUNTIME) != before:
        raise AssertionError("release binary changed during comparison")
    result = {
        "scope": "Two first-party Windows release fixtures; JVM stub is not Android OS",
        "release_sha256": before,
        "fixed_inputs_sha256": PINS,
        "field_results": checked,
        "lifecycle_result": launched,
        "jvm_reference_activity": stub[0],
        "android_reference": "NOT RUN",
        "rejections": negatives,
        "all_subprocesses_completed_synchronously": True,
    }
    raw = json.dumps(result, indent=2)
    if save:
        (HERE / "windows-proof.json").write_text(raw + "\n", encoding="utf-8")
    print(raw)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--save", action="store_true")
    main(parser.parse_args().save)

