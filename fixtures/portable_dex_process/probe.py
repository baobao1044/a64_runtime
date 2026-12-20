"""7O Windows CLI proof: two owned APKs compared to an independent JVM."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sys
import tempfile

from dex_oracle import DEX, PINS, Listing, apk_file
from jvm_oracle import HERE, checked, digest, execute_jvm, need, run

ROOT = HERE.parents[1]
EXE = ROOT / "target/release/a64_runtime.exe"
NORMAL = "apk-run-dex-portable-verified"
EXTERNAL = "apk-portable-unsupported-verified"
SIGNED_OTHER = ROOT / "fixtures/binder_ui/binder-ui-v2.apk"
SIGNED_OTHER_PIN = "74a50fcc9adb71aba304c672c4892e4e7f49f4cda0a7e8ddb83d39b09f8dfe16"
ROW = re.compile(r"dispatch kind=(constructor|static|virtual) caller=(\S+) pc=(\d+) "
                 r"declared=(\S+) selected=(\S+) receiver=(\S+)")
VALUE = re.compile(r"value=(-?\d+) steps=(\d+)")


def invoke(command, path, *args):
    return run([EXE, command, path, *args], ROOT)


def okay(result, sample, expected_value, expected_steps, expected_trace):
    need(result.returncode == 0 and not result.stderr,
         f"{sample}: release failed with {result.returncode}: {result.stderr!r}")
    lines = result.stdout.decode("ascii").splitlines()
    need(2 <= len(lines) <= 16, f"{sample}: unexpected output length")
    final = VALUE.fullmatch(lines[-1])
    need(final is not None, f"{sample}: no typed result")
    value, steps = (int(n) for n in final.groups())
    need(value == expected_value, f"{sample}: JVM={expected_value}, release={value}")
    need(steps == expected_steps, f"{sample}: signed DEX code-unit path steps={expected_steps}, runtime={steps}")
    actual = []
    for line in lines[:-1]:
        matched = ROW.fullmatch(line)
        need(matched is not None, f"{sample}: unexplained output {line!r}")
        kind, caller, pc, declared, selected, receiver = matched.groups()
        actual.append(dict(kind=kind, caller=caller, pc=int(pc), declared=declared,
                           selected=selected, receiver=receiver))
    need(actual == expected_trace,
         f"{sample}: runtime dispatch differs from signed DEX oracle\n{actual!r}\n{expected_trace!r}")
    return {"value": value, "java_value": expected_value, "steps": steps, "dispatch": actual}


def rejected(name, result, *must):
    text = result.stderr.decode("utf-8").strip()
    need(result.returncode > 0 and not result.stdout and text and all(m in text for m in must),
         f"{name}: expected terminal refusal with no stdout, got "
         f"{result.returncode}, stdout={result.stdout!r}, stderr={text!r}")
    return {"test": name, "exit_code": result.returncode, "stdout": [], "stderr": text}


def proof():
    need(sys.platform == "win32", "Windows acceptance proof only")
    need(EXE.resolve(strict=True) == EXE and EXE.is_file(), "expected verified local release path")
    release = digest(EXE)
    refs, jvm = execute_jvm()
    packages, negatives = {}, []
    for variant in ("alpha", "beta"):
        apk = apk_file(variant)
        listing = Listing(variant)
        results = {}
        for x, java in refs.items():
            steps, events = listing.walk(x)
            results[x] = okay(invoke(NORMAL, apk, x), (variant, x), java[variant], steps, events)
        # A headroom-free budget must work at the full recursive instruction count;
        # one instruction less must *not* publish even the completed prefix dispatches.
        caps = {}
        for x in (-5, 5):
            steps, events = listing.walk(x)
            caps[x] = okay(invoke(NORMAL, apk, x, steps), (variant, "exact_fuel", x),
                           refs[x][variant], steps, events)
            negatives.append(rejected(f"{variant} fuel {steps - 1} for input {x}",
                                      invoke(NORMAL, apk, x, steps - 1), "Fuel"))
        negatives.append(rejected(f"{variant} one fuel", invoke(NORMAL, apk, 5, 1), "Fuel"))
        negatives.append(rejected(f"{variant} unsigned", invoke(NORMAL, apk_file(variant, False), 5),
                                  "NoSigningBlock"))
        with tempfile.TemporaryDirectory(prefix="reject-dex-", dir=HERE) as temp:
            path = Path(temp) / "tampered.apk"
            need(path.parent.resolve(strict=True).parent == HERE, "temporary path escaped its scope")
            meta = listing.mutation(path)
            result = rejected(f"{variant} one-byte tamper", invoke(NORMAL, path, 5),
                              "signature verification", "DigestMismatch")
            negatives.append({**result, **meta})
        packages[variant] = {"apk_sha256": digest(apk), "entry": listing.entry,
                             "reference_class_hierarchy": listing.owners,
                             "matches": results, "exact_fuel_controls": caps}

    a, b = apk_file("alpha"), apk_file("beta")
    for x in (-5, -2147483648):
        ref = refs[x]["external_math_abs"]
        negative = rejected(f"external Math.abs({x})", invoke(EXTERNAL, a, x),
                            "Unsupported", "java/lang/Math", "abs")
        negatives.append({**negative, "standard_jvm_would_return": ref})
    negatives.append(rejected("beta has no authorized external fixture entry",
                              invoke(EXTERNAL, b, -5), "unchanged owned APK"))
    negatives.append(rejected("unrelated signed 7N fixture",
                              invoke(NORMAL, checked(SIGNED_OTHER, SIGNED_OTHER_PIN), 1), "unchanged owned APK"))
    negatives.append(rejected("i32 overflow on wire", invoke(NORMAL, a, "2147483648")))
    negatives.append(rejected("non-integer input on wire", invoke(NORMAL, a, "not-i32")))
    negatives.append(rejected("out-of-policy fuel", invoke(NORMAL, a, 5, 4097)))
    negatives.append(rejected("host cannot supply another method", invoke(NORMAL, a, 5, 40, "unsupported")))
    need(digest(EXE) == release, "release executable changed during probe")
    return {
        "scope": "Two different project-owned signed APKs on the Windows typed guest DEX interpreter, "
                 "one DEX unit per APK. No Android OS/UI, third-party apps, cross-DEX execution, "
                 "Chrome or Roblox tested.",
        "completed_utc": datetime.now(timezone.utc).isoformat(), "release_sha256": release,
        "normal_command": NORMAL, "negative_command": EXTERNAL,
        "fixed_inputs_sha256": PINS, "classes_dex_sha256": DEX, "jvm": jvm,
        "java_reference_results": refs, "packages": packages,
        "verified_primary_input_pairs": len(refs) * len(packages), "rejections": negatives,
        "all_subprocesses_completed_synchronously": True,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--save", action="store_true", help="write successful release proof JSON")
    args = parser.parse_args()
    report = json.dumps(proof(), indent=2, ensure_ascii=True) + "\n"
    if args.save:
        (HERE / "windows-proof.json").write_text(report, encoding="utf-8")
    print(report, end="")
