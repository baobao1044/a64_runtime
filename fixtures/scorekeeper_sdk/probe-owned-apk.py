"""Audit independent Pocket Rally source and observe the signed Wave 30 worker."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
WAVE30 = "a65156532986057f5adc497abe1f94c0592cdbc3"
APP = "org.a64runtime.scoreboard"
APK_NAME = "pocket-rally.apk"
FUEL = 1024  # Default verified input worker boot and click profile.
LIMIT = 2 * 1024 * 1024

SOURCE = {
    "ORACLE.md": "7e329f754715a624966dabad2342bb40d270906f80fe26af6d9e86c63694b6d3",
    "app/src/main/AndroidManifest.xml": "ee8b64eb9e3f06ea5dc12c81dfa99f373018752dbb0db52d5dbc0a4045352ec4",
    "app/src/main/java/org/a64runtime/scoreboard/ScoreActivity.java": "d969dfb7ab315947e0bd8a2ba7a0a383cf46b96dabedc94c2baf88b11c45b001",
    "app/src/main/res/layout/scoreboard.xml": "6e54afb43e39fc52995b1141585d920d3bce13990dc99b866dd47dba63fcacc5",
    "app/src/main/res/values/strings.xml": "b15593c43afe323bde83b3a97ba130bf2c40ca7f44e1f86db4215c3384acbbea",
}
EXPECTED_DIFF = {
    ".github/workflows/a64-wave-31-owned-pocket-rally.yml",
    "docs/OWNED-POCKET-RALLY-BASELINE.md",
    *("fixtures/scorekeeper_sdk/" + p for p in (
        *SOURCE, ".gitattributes", ".gitignore", "app/build.gradle", "settings.gradle",
        "build-owned-apk.ps1", "probe-owned-apk.py",
    )),
}
TAP_ORACLE = [("Bonus (+5)", 5), ("Pair (+2)", 7), ("Pair (+2)", 9), ("Bonus (+5)", 14)]
STARTUP_PREFIXES = (
    ("signature verification:", "admission-stop"),
    ("portable text byte pin:", "admission-stop"),
    ("portable text package does not match", "admission-stop"),
    ("portable text manifest:", "manifest-compatibility-stop"),
    ("no supported launcher Activity", "manifest-compatibility-stop"),
    ("portable text class path:", "dex-path-compatibility-stop"),
    ("portable text link:", "dex-link-compatibility-stop"),
    ("manifest launcher has no unique owned DEX definition", "dex-link-compatibility-stop"),
    ("portable text resources:", "resource-compatibility-stop"),
    ("portable input boot:", "activity-compatibility-stop"),
)


def require(ok: bool, why: str) -> None:
    if not ok:
        raise ValueError(why)


def git(cwd: Path, *args: str) -> str:
    return subprocess.check_output(("git", *args), cwd=cwd, text=True, timeout=20).strip()


def sha(path: Path) -> str:
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def audit_source() -> str:
    candidate = git(ROOT, "rev-parse", "HEAD")
    require(git(ROOT, "rev-parse", "HEAD^") == WAVE30, "Wave 31 is not based directly on exact Wave 30")
    require(set(git(ROOT, "diff", "--name-only", WAVE30, candidate).splitlines()) == EXPECTED_DIFF,
            "unexpected change outside the independent source and proof harness")
    require(not git(ROOT, "status", "--porcelain", "--untracked-files=no"), "tracked checkout is dirty")
    actual = {p.relative_to(HERE).as_posix() for p in (HERE / "app/src/main").rglob("*") if p.is_file()}
    require(actual == set(SOURCE) - {"ORACLE.md"}, "extra, missing, or changed app inputs")
    for relative, digest in SOURCE.items():
        require(sha(HERE / relative) == digest, f"independently authored source changed: {relative}")
    return candidate


def sanitize(stderr, roots) -> str:
    stderr.seek(0)
    msg = stderr.read(4096).decode("utf-8", errors="replace")
    for path in roots:
        for spelling in (str(path), path.as_posix()):
            msg = msg.replace(spelling, "<local-path>")
    # Frames and action handles are private to a worker lifetime. Never store them.
    msg = re.sub(r"\b[0-9a-fA-F]{72}\b", "[redacted session handle]", msg)
    return "\n".join(line.strip() for line in msg.splitlines()[:8]).strip()


def phase_from_error(msg: str) -> str:
    for prefix, phase in STARTUP_PREFIXES:
        if prefix in msg:
            return phase
    return "unclassified-startup-stop"


def visible_rows(frame) -> list[list[str | bool]]:
    return [[row.text, row.button] for row in frame.rows]


def assert_scene(frame, score: int, kind: str) -> None:
    expected = [
        ["Pocket Rally", False], [f"Score: {score}", False],
        ["Pair (+2)", True], ["Bonus (+5)", True],
    ]
    require(frame.kind == kind and not frame.can_back, "unexpected frame kind/navigation")
    require(visible_rows(frame) == expected, "rows do not match independent Pocket Rally oracle")
    require(all(row.action is not None for row in frame.rows if row.button),
            "visible buttons lack executable routes")
    require(len({row.action for row in frame.rows if row.button}) == 2,
            "buttons do not have distinct routes")


def probe(runtime: Path, apk: Path, digest: str, report: dict) -> None:
    sys.path.insert(0, str(runtime))
    from runtime_frontend.portable_input import Pipe, ProtocolError, Rejected

    exe = runtime / "target/release/a64_runtime.exe"
    argv = [str(exe), "apk-portable-input-verified", str(apk), digest, str(FUEL)]

    def session(want_clicks: bool, observations: list, child: dict) -> None:
        phase = "boot"
        valid_frame = False
        failure = None
        with tempfile.TemporaryFile(mode="w+b") as stderr:
            process = subprocess.Popen(
                argv, cwd=runtime, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=stderr,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            pipe = Pipe(process, timeout=10.0)
            try:
                frame = pipe.boot()
                valid_frame = True
                observations.append({"action": "boot", "rows": visible_rows(frame), "steps": frame.steps})
                assert_scene(frame, 0, "boot")
                if want_clicks:
                    for action, score in TAP_ORACLE:
                        phase = f"click {action}"
                        index = next(i for i, row in enumerate(frame.rows) if row.button and row.text == action)
                        frame = pipe.click(frame, index)
                        observations.append({"action": action, "rows": visible_rows(frame), "steps": frame.steps})
                        assert_scene(frame, score, "click")
                phase = "complete"
            except Rejected as err:
                failure = "worker-rejected"
                child["rejection"] = str(err)
            except (ProtocolError, OSError):
                failure = "worker-protocol-stop"
            except (ValueError, StopIteration) as err:
                failure = "oracle-mismatch"
                child["mismatch"] = str(err)
            finally:
                if failure and not valid_frame:
                    try:
                        process.wait(timeout=1.0)
                    except subprocess.TimeoutExpired:
                        pass
                try:
                    pipe.close(graceful=valid_frame)
                except (ProtocolError, OSError):
                    if failure is None:
                        failure = "worker-close-stop"
                child["exit_code"] = process.poll()
                child["stderr"] = sanitize(stderr, (runtime, apk, ROOT))
                child["phase"] = phase
        if failure:
            if phase == "boot" and not valid_frame and child["exit_code"] not in (0, None):
                failure = phase_from_error(child["stderr"])
            child["outcome"] = failure
        elif child["stderr"] or child["exit_code"] != 0:
            child["outcome"] = "worker-close-stop"
        else:
            child["outcome"] = "observed"

    first, cold = {}, {}
    report["initial_process"] = first
    report["observed"] = []
    session(True, report["observed"], first)
    if first["outcome"] != "observed":
        report["outcome"] = first["outcome"]
        report["first_runtime_stop"] = first["stderr"] or first.get("mismatch") or first.get("rejection")
        return

    report["cold_process"] = cold
    report["cold_observed"] = []
    session(False, report["cold_observed"], cold)
    if cold["outcome"] != "observed":
        report["outcome"] = cold["outcome"]
        report["first_runtime_stop"] = cold["stderr"] or cold.get("mismatch") or cold.get("rejection")
        return
    report["outcome"] = "all-android-qa-oracle-matched-in-headless-worker"
    report["first_runtime_stop"] = None


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--source-only", action="store_true")
    p.add_argument("--runtime", type=Path)
    p.add_argument("--fixture", type=Path)
    p.add_argument("--expected-sha256")
    p.add_argument("--expected-bytes", type=int)
    p.add_argument("--out", type=Path)
    a = p.parse_args()

    source_commit = audit_source()
    print(f"Independent Pocket Rally sources match pins at {source_commit}.")
    if a.source_only:
        return 0
    require(os.name == "nt", "signed runtime baseline requires the hosted Windows x64 worker")
    require(all((a.runtime, a.fixture, a.expected_sha256, a.expected_bytes, a.out)),
            "missing fixture, runtime, pin, byte count, or output")
    runtime = a.runtime.resolve(strict=True)
    fixture = a.fixture.resolve(strict=True)
    out = a.out.resolve()
    apk = fixture / APK_NAME
    digest = a.expected_sha256
    require(re.fullmatch(r"[0-9a-f]{64}", digest) is not None, "invalid independent build pin")
    require(0 < a.expected_bytes <= LIMIT and apk.stat().st_size == a.expected_bytes, "pinned byte count differs")
    require((fixture / "SHA256SUMS").read_text(encoding="utf-8").splitlines() == [f"{digest}  {APK_NAME}"],
            "downloaded manifest differs from the build pin")
    require(sha(apk) == digest, "download has different bytes than the separately pinned APK")
    provenance = json.loads((fixture / "build-provenance.json").read_text(encoding="utf-8"))
    require(provenance["project"] == APP and provenance["source_commit"] == source_commit
            and provenance["apk_sha256"] == digest and provenance["apk_bytes"] == a.expected_bytes
            and provenance["apk_signing_v2_verified"] is True,
            "build provenance differs from the checked-in independent source or artifact pin")
    require(git(runtime, "rev-parse", "HEAD") == WAVE30
            and not git(runtime, "status", "--porcelain", "--untracked-files=no"),
            "runtime is not an unchanged exact Wave 30 checkout")
    exe = runtime / "target/release/a64_runtime.exe"
    report = {
        "fixture": APP, "fixture_source_commit": source_commit, "apk_sha256": digest,
        "apk_bytes": a.expected_bytes, "official_apksigner_v2_verified_at_build": True,
        "runtime_commit": WAVE30, "runtime_exe_sha256": sha(exe),
        "command": ["a64_runtime.exe", "apk-portable-input-verified", APK_NAME, digest, str(FUEL)],
        "headless_windows_worker": True, "android_device_run": False, "visible_window": False,
        "outcome": "incomplete",
    }
    try:
        probe(runtime, apk, digest, report)
    finally:
        report["apk_unchanged_after_run"] = sha(apk) == digest
        out.parent.mkdir(parents=True, exist_ok=True)
        with out.open("x", encoding="utf-8") as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
            f.write("\n")
        print(json.dumps(report, indent=2, ensure_ascii=True))
    observed = {phase for _, phase in STARTUP_PREFIXES} | {
        "all-android-qa-oracle-matched-in-headless-worker", "oracle-mismatch", "worker-rejected",
    }
    return 0 if report["apk_unchanged_after_run"] and report["outcome"] in observed else 1


if __name__ == "__main__":
    raise SystemExit(main())
