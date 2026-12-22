"""One timed fresh Settings adapter session, plus untimed eligibility checks."""
import argparse
import json
import sys
import time
from pathlib import Path

EXE = "target/release/a64_runtime.exe"


def sample(root, apk):
    sys.path.insert(0, str(root))
    from runtime_frontend import portable_input as adapter
    from runtime_frontend import probe_settings_input as oracle

    for module in (adapter, oracle):
        oracle.check(Path(module.__file__).resolve().parent == root / "runtime_frontend",
                     "not_packaged_adapter")
    binary = (root / EXE).resolve(strict=True)
    oracle.check(adapter.EXE.resolve() == binary, "not_packaged_binary")
    oracle.owned_digest(apk)
    report = {"children": []}
    now = time.perf_counter_ns
    clocks = {}

    t = now()
    pipe = adapter.Pipe.launch(settings_apk=apk, exe=binary)
    healthy = False
    try:
        boot = pipe.boot()
        inc, show = oracle.settings(boot, 0, "boot")
        clocks["launch_to_settings_0"] = now() - t

        one = pipe.click(boot, inc)
        oracle.settings(one, 1, "click")
        two = pipe.click(one, inc)
        oracle.settings(two, 2, "click")

        t = now()
        first_summary = pipe.click(two, show)
        oracle.summary(first_summary, 2)
        clocks["show_to_summary_2"] = now() - t

        t = now()
        restored = pipe.back(first_summary)
        inc, show = oracle.settings(restored, 2, "back")
        oracle.check(restored.steps == 0, "back_guest_steps")
        clocks["back_to_retained_settings_2"] = now() - t

        oracle.stale_without_send(pipe, two, inc)
        oracle.check(pipe.frame is restored, "stale_click_disturbed_committed_frame")
        three = pipe.click(restored, inc)
        oracle.settings(three, 3, "click")
        oracle.summary(pipe.click(three, show), 3)
        healthy = True
    finally:
        oracle.shutdown(pipe, healthy, report)

    cold = adapter.Pipe.launch(settings_apk=apk, exe=binary)
    healthy = False
    try:
        oracle.settings(cold.boot(), 0, "boot")
        healthy = True
    finally:
        oracle.shutdown(cold, healthy, report)
    oracle.owned_digest(apk)
    result = dict(ns=clocks, children=report["children"], settings_flow_passed=True,
                  stale_without_send=True, cold_zero=True)
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--root", type=Path, required=True)
    p.add_argument("--apk", type=Path, required=True)
    a = p.parse_args()
    try:
        report = sample(a.root.resolve(strict=True), a.apk.resolve(strict=True))
    except Exception as error:
        # Raw frames, action handles, PIDs, absolute paths and stderr are not receipts.
        print(json.dumps({"failure_type": type(error).__name__}))
        return 1
    print(json.dumps(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
