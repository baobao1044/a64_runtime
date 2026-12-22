"""Headless Windows probe for the exact original signed Settings APK."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
from unittest.mock import patch

from .portable_input import Pipe, Rejected

PIN = "0aaed041ef79486c8eb000faa1540dcb685ac2dc7012af878cbc4190ec415dd9"
APK_BYTES = 10359


def check(condition: bool, category: str) -> None:
    if not condition:
        raise AssertionError(category)


def owned_digest(apk: Path) -> str:
    with apk.open("rb") as stream:
        data = stream.read(APK_BYTES + 1)
    check(len(data) == APK_BYTES, "apk_size")
    value = hashlib.sha256(data).hexdigest()
    check(value == PIN, "apk_pin")
    return value


def settings(frame, counter: int, kind: str) -> tuple[int, int]:
    check(frame.kind == kind and not frame.can_back, "settings_navigation")
    expected = [("Settings", False), (str(counter), False),
                ("Increment", True), ("Show summary", True)]
    check([(row.text, row.button) for row in frame.rows] == expected, "settings_rows")
    actions = tuple(i for i, row in enumerate(frame.rows) if row.button)
    check(actions == (2, 3), "settings_distinct_action_indices")
    return actions


def summary(frame, counter: int) -> None:
    check(frame.kind == "click" and frame.can_back, "summary_navigation")
    check([(row.text, row.button) for row in frame.rows] ==
          [(f"Summary: {counter}", False)], "summary_rows")


def stale_without_send(pipe, frame, row) -> None:
    # A failed local guard must not even write bytes to the real child.
    with patch.object(pipe, "_send", side_effect=AssertionError("stale_sent")) as send:
        try:
            pipe.click(frame, row)
        except Rejected as error:
            check(error.args == ("handle",), "stale_rejection_kind")
        else:
            raise AssertionError("stale_accepted")
        check(not send.called, "stale_sent")


def shutdown(pipe, healthy: bool, report: dict) -> None:
    try:
        pipe.close(graceful=healthy)
    finally:
        report["children"].append({
            "graceful_requested": healthy,
            "returncode": pipe.process.poll(),
            "reaped": pipe.process.poll() is not None,
        })
    check(pipe.process.poll() is not None, "child_not_reaped")
    if healthy:
        check(pipe.process.returncode == 0, "child_exit")


def probe(runtime: Path, apk: Path, report: dict) -> None:
    check(os.name == "nt", "requires_windows")
    check(runtime.is_file(), "runtime_missing")
    report["apk_sha256_before"] = owned_digest(apk)
    steps = report["checks"]
    try:
        pipe = Pipe.launch(settings_apk=apk, exe=runtime)
        healthy = False
        try:
            boot = pipe.boot()
            inc, show = settings(boot, 0, "boot")
            steps.append("settings_0")
            one = pipe.click(boot, inc)
            settings(one, 1, "click")
            steps.append("settings_1")
            two = pipe.click(one, inc)
            settings(two, 2, "click")
            steps.append("settings_2")
            first_summary = pipe.click(two, show)
            summary(first_summary, 2)
            steps.append("summary_2")
            restored = pipe.back(first_summary)
            inc, show = settings(restored, 2, "back")
            check(restored.steps == 0, "back_steps")
            steps.append("back_settings_2")
            stale_without_send(pipe, two, inc)
            steps.append("stale_callback_rejected_locally")
            three = pipe.click(restored, inc)
            settings(three, 3, "click")
            steps.append("settings_3")
            summary(pipe.click(three, show), 3)
            steps.append("summary_3")
            healthy = True
        finally:
            shutdown(pipe, healthy, report)
        cold = Pipe.launch(settings_apk=apk, exe=runtime)
        healthy = False
        try:
            settings(cold.boot(), 0, "boot")
            steps.append("cold_settings_0")
            healthy = True
        finally:
            shutdown(cold, healthy, report)
    finally:
        report["apk_sha256_after"] = owned_digest(apk)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--apk", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True, help="JSON report file, outside fixture inputs")
    args = parser.parse_args()
    runtime, apk, out = (path.resolve() for path in (args.runtime, args.apk, args.out))
    if out in (runtime, apk) or out.exists():
        parser.error("--out must be a new file separate from the inputs")
    report = {"mode": "headless_windows", "visible_window": False, "status": "FAIL",
              "fixture_artifact": 17462832469, "fixture_run": 50858470631,
              "checks": [], "children": []}
    try:
        probe(runtime, apk, report)
        report["status"] = "PASS"
    except Exception as error:
        # Never serialize raw frames, tokens, paths, stderr, or error messages.
        report["failure_type"] = type(error).__name__
    with out.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2)
        stream.write("\n")
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
