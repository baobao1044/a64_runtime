"""Run the direct native export diagnostic on the one immutable owned fixture."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import zipfile

BASE = "4411726bf7c7e4e2039bf1be18f253617878511f"
BUILD_SOURCE = "68b9823fb58cb6cd201359947224ad93fad2d862"
APK_PIN = "318c1676de905f9330d3c27368bef230c40b6601dff1a34a8a484d0caf8de0f6"
ELF_PIN = "b098bf30d3bb4f3f1601b6486907f320f8f98bdf858663bc876749c022b5b3b4"
SO = "lib/arm64-v8a/libgardentally.so"
TEST = "original_garden_native_export"
EXPORT = "Java_org_a64runtime_gardentally_HarvestActivity_estimate"
CASES = [(2, 3, 35), (3, 3, 42), (100000, 100000, 10001100000), (-5, 3, -14), (0, 0, 0), (2, 3, 35)]
CASE = re.compile(
    r"WAVE66_CASE beans=(-?\d+) peas=(-?\d+) expected=(-?\d+) actual=(-?\d+) "
    r"instructions=(\d+) traps=(\d+) native_entries=(\d+) interpreter_steps=(\d+)"
)


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def pin(data, size, digest):
    return len(data) == size and sha256(data).hexdigest() == digest


def verify(input_dir):
    apk = input_dir / "garden-tally.apk"
    require(apk.stat().st_size == 28198 and pin(apk.read_bytes(), 28198, APK_PIN),
            "exact original owned signed Garden APK required")
    manifest = input_dir / "build-provenance.json"
    require(manifest.stat().st_size <= 4096, "unexpected build provenance")
    source = json.loads(manifest.read_text(encoding="utf-8"))
    fixed = {"source_commit": BUILD_SOURCE, "apk_sha256": APK_PIN, "apk_bytes": 28198,
             "native_member": SO, "native_sha256": ELF_PIN, "native_bytes": 4096,
             "native_jni_export": EXPORT, "apk_signing_v2_verified": True,
             "zipalign_verified": True, "independent_qa_source_pinned": True,
             "agp": "8.6.1", "gradle": "8.7", "sdk": 35, "build_tools": "35.0.0",
             "ndk": "27.3.13750724", "sdk_cmake": "3.30.5", "licenses_accepted_by_workflow": False}
    require(all(source.get(k) == value for k, value in fixed.items()),
            "official original build provenance mismatch")
    with zipfile.ZipFile(apk) as archive:
        entries = archive.infolist()
        names = [e.filename for e in entries]
        require(len(entries) <= 64 and len(entries) == len(set(names))
                and sum(e.file_size for e in entries) <= 1 << 20
                and [name for name in names if name.startswith("lib/") and name.endswith(".so")] == [SO]
                and archive.getinfo(SO).file_size == 4096 and archive.testzip() is None,
                "owned APK archive mismatch")
        elf = archive.read(SO)
    require(pin(elf, 4096, ELF_PIN), "original native member bytes changed")
    return apk, fixed, elf


def git(*args):
    return subprocess.check_output(["git", *args], text=True, timeout=10).strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifact", type=Path, required=True)
    parser.add_argument("--proof", type=Path, required=True)
    parser.add_argument("--triple", choices=("x86_64-pc-windows-msvc", "x86_64-unknown-linux-gnu"), required=True)
    args = parser.parse_args()
    windows = sys.platform == "win32"
    require(windows == args.triple.endswith("msvc"), "host does not match selected triple")
    require(git("rev-parse", "HEAD^") == BASE
            and not git("diff", "--name-only", BASE, "HEAD", "--",
                        "src", "runtime_frontend", "Cargo.toml", "Cargo.lock")
            and not git("status", "--porcelain", "--untracked-files=no"),
            "this diagnostic must run against the exact public Wave64 runtime")
    apk, provenance, elf = verify(args.artifact)
    args.proof.mkdir(exist_ok=True, parents=True)
    with tempfile.TemporaryDirectory(prefix="wave66-owned-garden-") as scratch:
        so = Path(scratch) / "libgardentally.so"
        so.write_bytes(elf)
        require(pin(so.read_bytes(), 4096, ELF_PIN), "extract changed native bytes")
        env = dict(os.environ, A64_WAVE66_OWNED_ELF=str(so))
        test = subprocess.run(
            ["cargo", "+1.100.1-" + args.triple, "test", "--offline", "--locked", "--release",
             "--test", "owned_garden_native", TEST, "--", "--exact", "--ignored", "--nocapture", "--color", "never"],
            env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=800,
        )
        output = test.stdout.replace(str(so), "<owned-elf>").replace(str(apk.resolve()), "<owned-apk>")
        rows = [list(map(int, match.groups())) for match in CASE.finditer(output)]
        unchanged = pin(so.read_bytes(), 4096, ELF_PIN) and pin(apk.read_bytes(), 28198, APK_PIN)
    bounds = "WAVE66_BOUNDARY two fresh guest spaces, zero-budget refused, no allocation/RELRO/errno drift" in output
    success = test.returncode == 0 and "test result: ok. 1 passed; 0 failed" in output and bounds
    success = success and [tuple(row[:3]) for row in rows] == CASES and unchanged
    success = success and all(row[2] == row[3] and row[4:6] == [18, 0] and
                              ((row[6] > 0 and row[7] == 0) if windows else row[6:8] == [0, 18])
                              for row in rows)
    result = {
        "test_commit": git("rev-parse", "HEAD"), "runtime": BASE, "original_apk_run": 50995929153,
        "original_apk_artifact": 17521135330, "toolchain": "1.100.1-" + args.triple,
        "provenance": provenance, "apk_and_elf_unchanged": unchanged,
        "outcome": "owned-export-ran" if success else "owned-export-not-qualified",
        "cases": [dict(zip(("beans", "peas", "expected", "actual", "instructions", "trap_calls",
                            "native_entries", "interpreter_steps"), row)) for row in rows],
        "bounds_verified": bounds, "native_test_exit": test.returncode,
        "counter_source": "same approved guest memory and arguments, separate checked DbtEngine replay",
        "checkpoints": [line.strip() for line in output.splitlines() if "WAVE66_STOP stage=" in line],
        "dex_to_jni_tested": False, "original_activity_ran": False, "host_dlopen": False,
    }
    (args.proof / "native-measurement.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    (args.proof / "native-test.txt").write_text(output, encoding="utf-8")
    print(output)
    require(success, "the original owned native export did not qualify; inspect exact measured stop")


if __name__ == "__main__":
    main()
