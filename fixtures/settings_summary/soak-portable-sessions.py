"""Bounded Windows host-session soak for the unchanged owned Settings APK.

Routing identities and worker packets remain in memory and never enter the
report. This measures the host preview protocol, not Android/device behavior.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import math
import os
from pathlib import Path
import runpy
import threading
import time

SUPPORT = runpy.run_path(str(Path(__file__).with_name("compare-portable-back-navigation.py")))
Worker, check = SUPPORT["Worker"], SUPPORT["check"]
summary = SUPPORT["summary"]
verify_checkout, sha256, require_apk = (
    SUPPORT["checkout_exe"], SUPPORT["sha256"], SUPPORT["require_apk"]
)
PIN, SIZE = SUPPORT["PIN"], SUPPORT["SIZE"]
RUNTIME_COMMIT = "f5b48c5941ed784f7ba502e580c5e4ef41696bca"
WIDTHS = (1, 2, 4)
ROUNDS = 2
COMMAND_LIMIT = 79
FUEL = 256


def timing(milliseconds):
    if not milliseconds:
        return None
    ordered = sorted(milliseconds)
    return {
        "samples": len(ordered),
        "p50": round(ordered[math.ceil(0.50 * len(ordered)) - 1], 3),
        "p95": round(ordered[math.ceil(0.95 * len(ordered)) - 1], 3),
        "max": round(ordered[-1], 3),
    }


class MeasuredWorker(Worker):
    def __init__(self, exe, apk, cwd, record):
        self.record = record
        self.latencies = []
        super().__init__(exe, apk, cwd)

    def send(self, command):
        check(self.record["commands"] < COMMAND_LIMIT, "Worker command budget exhausted.")
        self.record["commands"] += 1
        super().send(command)

    def measure(self, phase, command, verify, *, rejected=False):
        self.record["phase"] = phase
        start = time.perf_counter()
        self.send(command)
        result = verify()
        self.latencies.append((time.perf_counter() - start) * 1000)
        key = "expected_rejections" if rejected else "accepted"
        self.record[key] += 1
        return result

    def reject(self, phase, command, response):
        self.measure(phase, command, lambda: self.response(response), rejected=True)

    def measured_close(self):
        self.record["phase"] = "close"
        start = time.perf_counter()
        self.close()
        self.latencies.append((time.perf_counter() - start) * 1000)
        self.record["accepted"] += 1


def settings(worker, kind, count):
    _, actions, marker, steps = worker.frame(kind, str(count))
    return tuple(actions), marker, steps


def summary_frame(worker, kind, count):
    _, marker, steps = summary(worker, kind, str(count))
    return marker, steps


def repeat_forward_back(worker, slot, actions, marker, record):
    retired = set()
    count = 0
    for target in (2 + 2 * slot, 3 + 2 * slot):
        for count in range(count + 1, target + 1):
            new_actions, new_marker, steps = worker.measure(
                "increment", f"CLICK {actions[0]} {FUEL}",
                lambda: settings(worker, "click", count),
            )
            check((new_actions, new_marker) == (actions, marker) and steps > 0,
                  "Increment did not retain the Settings route.")

        summary_marker, steps = worker.measure(
            "forward", f"CLICK {actions[1]} {FUEL}",
            lambda: summary_frame(worker, "click", target),
        )
        retired.update((*actions, marker))
        check(summary_marker not in retired and steps > 0, "Forward reused a route.")
        worker.reject("retired_settings_action", f"CLICK {actions[0]} {FUEL}", b"REJECT handle\n")
        worker.reject("retired_settings_header", f"BACK {marker}", b"REJECT handle\n")
        still, _ = worker.measure("summary_state", "STATE", lambda: summary_frame(worker, "state", target))
        check(still == summary_marker, "Rejected input changed Summary.")

        actions, marker, steps = worker.measure(
            "back", f"BACK {summary_marker}", lambda: settings(worker, "back", target),
        )
        retired.add(summary_marker)
        check(steps == 0 and retired.isdisjoint((*actions, marker)), "Back reused a route or ran guest code.")
        worker.reject("retired_summary_header", f"BACK {summary_marker}", b"REJECT handle\n")
        worker.reject("empty_back_stack", f"BACK {marker}", b"REJECT runtime\n")
        again, again_marker, _ = worker.measure(
            "restored_state", "STATE", lambda: settings(worker, "state", target),
        )
        check((again, again_marker) == (actions, marker), "Rejected Back changed Settings.")
        record["summary_counts_verified"].append(target)
    # Used privately by a fresh worker in this batch. Never inserted in report.
    return actions[0], marker


def record_failure(record):
    record["unexpected_errors"] += 1
    record["failure_phases"].append(record["phase"])


def run_session(exe, apk, cwd, slot, launch=None, boots=None, *, peers=None,
                peer_checks=None, retired=(), cold=False):
    record = {
        "kind": "cold" if cold else "retained", "slot": slot,
        "commands": 0, "accepted": 0, "expected_rejections": 0,
        "unexpected_errors": 0, "failure_phases": [], "summary_counts_verified": [],
        "boot_zero_verified": False, "live_peer_isolation_verified": False,
        "phase": "launch_barrier",
    }
    worker = None
    prior = None
    start = time.perf_counter()
    try:
        if launch is not None:
            launch.wait(timeout=45)
        record["phase"] = "boot"
        boot_start = time.perf_counter()
        worker = MeasuredWorker(exe, apk, cwd, record)
        actions, marker, boot_steps = settings(worker, "boot", 0)
        check(boot_steps > 0, "Cold boot did not execute guest instructions.")
        record["boot_zero_verified"] = True
        record["boot_guest_steps"] = boot_steps
        record["boot_ms"] = round((time.perf_counter() - boot_start) * 1000, 3)
        if boots is not None:
            # Each slot has one writer; nobody reads until all boots complete.
            peers[slot] = (actions, marker)
            record["phase"] = "live_boot_barrier"
            boots.wait(timeout=45)
        if peer_checks is not None:
            record["phase"] = "live_peer_route_uniqueness"
            routes = [token for peer_actions, peer_marker in peers for token in (*peer_actions, peer_marker)]
            check(len(routes) == len(set(routes)), "Live workers did not have distinct routes.")
            neighbor_actions, neighbor_marker = peers[(slot + 1) % len(peers)]
            worker.reject("live_peer_action", f"CLICK {neighbor_actions[0]} {FUEL}", b"REJECT handle\n")
            worker.reject("live_peer_header", f"BACK {neighbor_marker}", b"REJECT handle\n")
            again, again_marker, _ = worker.measure(
                "live_peer_state", "STATE", lambda: settings(worker, "state", 0),
            )
            check((again, again_marker) == (actions, marker), "Peer routes changed local Settings.")
            record["phase"] = "live_peer_checks_barrier"
            peer_checks.wait(timeout=45)
            record["live_peer_isolation_verified"] = True
        if cold:
            for old_action, old_marker in retired:
                check({old_action, old_marker}.isdisjoint((*actions, marker)), "Cold launch reused a route.")
                worker.reject("retired_process_action", f"CLICK {old_action} {FUEL}", b"REJECT handle\n")
                worker.reject("retired_process_header", f"BACK {old_marker}", b"REJECT handle\n")
            worker.reject("cold_empty_back_stack", f"BACK {marker}", b"REJECT runtime\n")
            again, again_marker, _ = worker.measure("cold_state", "STATE", lambda: settings(worker, "state", 0))
            check((again, again_marker) == (actions, marker), "Cold Settings changed unexpectedly.")
        else:
            prior = repeat_forward_back(worker, slot, actions, marker, record)
        worker.measured_close()
    except Exception:
        # Worker errors can embed argv, response content or filesystem paths.
        # Report only our fixed phase names and never emit raw exception data.
        record_failure(record)
        for barrier in (launch, boots, peer_checks):
            if barrier is not None:
                barrier.abort()
    finally:
        if worker is not None:
            try:
                worker.finish()
            except Exception:
                record["phase"] = "shutdown_or_apk_pin"
                record_failure(record)
    record["wall_ms"] = round((time.perf_counter() - start) * 1000, 3)
    record["command_latency_ms"] = timing(worker.latencies if worker is not None else [])
    record.pop("phase")
    return record, prior


def batch(exe, apk, cwd, width, round_index):
    launch = threading.Barrier(width)
    boots = threading.Barrier(width)
    peer_checks = threading.Barrier(width) if width > 1 else None
    peers = [None] * width
    with ThreadPoolExecutor(max_workers=width) as pool:
        futures = [
            pool.submit(run_session, exe, apk, cwd, slot, launch, boots, peers=peers, peer_checks=peer_checks)
            for slot in range(width)
        ]
        results = [future.result() for future in futures]
    # Exercise a real cold process after the whole active batch has exited.
    retired = tuple(prior for record, prior in results if prior and not record["unexpected_errors"])
    fresh, _ = run_session(exe, apk, cwd, 0, retired=retired, cold=True)
    return {
        "width": width, "round": round_index,
        "sessions": [record for record, _ in results],
        "fresh": fresh,
    }


def divergent_pair(exe, apk, cwd):
    """Hold a genuine Summary open in A while B starts and advances separately."""
    records = [
        {"kind": "divergent", "worker": label, "commands": 0, "accepted": 0,
         "expected_rejections": 0, "unexpected_errors": 0, "failure_phases": [],
         "phase": "boot"}
        for label in ("A", "B")
    ]
    a_record, b_record = records
    verified = []
    workers = []
    active = a_record
    started = time.perf_counter()
    try:
        a = MeasuredWorker(exe, apk, cwd, a_record)
        workers.append(a)
        a_actions, a_settings, _ = settings(a, "boot", 0)
        for count in (1, 2):
            actions, marker, _ = a.measure(
                "A_increment", f"CLICK {a_actions[0]} {FUEL}", lambda: settings(a, "click", count),
            )
            check((actions, marker) == (a_actions, a_settings), "A unexpectedly replaced its Settings actions.")
        a_summary, _ = a.measure(
            "A_forward_to_two", f"CLICK {a_actions[1]} {FUEL}", lambda: summary_frame(a, "click", 2),
        )

        active = b_record
        b = MeasuredWorker(exe, apk, cwd, b_record)
        workers.append(b)
        b_actions, b_settings, _ = settings(b, "boot", 0)
        check(set((*b_actions, b_settings)).isdisjoint((*a_actions, a_settings, a_summary)),
              "B unexpectedly shared routing with A.")
        b_next, b_marker, _ = b.measure(
            "B_increment", f"CLICK {b_actions[0]} {FUEL}", lambda: settings(b, "click", 1),
        )
        check((b_next, b_marker) == (b_actions, b_settings), "B unexpectedly replaced its Settings actions.")
        b_summary, _ = b.measure(
            "B_forward_to_one", f"CLICK {b_actions[1]} {FUEL}", lambda: summary_frame(b, "click", 1),
        )
        check(b_summary != a_summary, "A and B shared a Summary marker.")

        active = a_record
        marker, _ = a.measure("A_summary_still_two", "STATE", lambda: summary_frame(a, "state", 2))
        check(marker == a_summary, "B's work changed A's live Summary.")
        verified.append("A stayed at Summary: 2 while B booted at 0 and reached Summary: 1")
        a_restored, a_new_marker, steps = a.measure(
            "A_back_to_two", f"BACK {a_summary}", lambda: settings(a, "back", 2),
        )
        check(steps == 0 and set((*a_restored, a_new_marker)).isdisjoint(
            (*a_actions, a_settings, a_summary, *b_actions, b_settings, b_summary)),
            "A's Back did not isolate and refresh its Settings actions.")

        active = b_record
        marker, _ = b.measure("B_unchanged_after_A_back", "STATE", lambda: summary_frame(b, "state", 1))
        check(marker == b_summary, "A's Back changed B's live Summary.")
        verified.append("Back on A left B's Summary: 1 and its frame identity unchanged")

        active = a_record
        a.measured_close()
        active = b_record
        marker, _ = b.measure("B_unchanged_after_A_close", "STATE", lambda: summary_frame(b, "state", 1))
        check(marker == b_summary, "Closing A changed B's live Summary.")
        b_restored, b_new_marker, steps = b.measure(
            "B_back_to_one", f"BACK {b_summary}", lambda: settings(b, "back", 1),
        )
        check(steps == 0 and set((*b_restored, b_new_marker)).isdisjoint(
            (*b_actions, b_settings, b_summary, *a_restored, a_new_marker)),
            "B's Back did not isolate and refresh its Settings actions.")
        actions, marker, _ = b.measure(
            "B_continue_to_two", f"CLICK {b_restored[0]} {FUEL}", lambda: settings(b, "click", 2),
        )
        check((actions, marker) == (b_restored, b_new_marker), "B did not continue using its restored scene.")
        b.measured_close()
        verified.append("after A closed, B still showed 1, returned to Settings 1 and incremented to 2")
    except Exception:
        record_failure(active)
    finally:
        for worker in workers:
            try:
                worker.finish()
            except Exception:
                worker.record["phase"] = "shutdown_or_apk_pin"
                record_failure(worker.record)
            worker.record["command_latency_ms"] = timing(worker.latencies)
        for record in records:
            record.pop("phase")
    return {"peak_live_processes": len(workers), "sessions": records, "verified": verified,
            "wall_ms": round((time.perf_counter() - started) * 1000, 3)}


def artifact_path(path):
    fixture = path.resolve(strict=True)
    apk = fixture / "settings-summary.apk" if fixture.is_dir() else fixture
    check(apk.name == "settings-summary.apk", "Expected the original artifact member name.")
    require_apk(apk)
    if fixture.is_dir():
        check({p.name for p in fixture.glob("*.apk")} == {apk.name}, "Expected only the original APK.")
        check((fixture / "SHA256SUMS").read_text(encoding="utf-8").splitlines() == [f"{PIN}  {apk.name}"],
              "Artifact manifest and expected pin disagree.")
    return apk


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "fixture", "out"):
        parser.add_argument("--" + name, required=True, type=Path)
    args = parser.parse_args()
    try:
        args.out.mkdir(parents=True, exist_ok=True)
    except OSError:
        return 1
    proof = {
        "schema": 1,
        "runtime_commit": RUNTIME_COMMIT,
        "artifact": {"run_id": 50858470631, "artifact_id": 17462832469},
        "apk_sha256": PIN, "apk_bytes": SIZE,
        "host_preview_only": True, "android_device_run": False,
        "command_limit_per_process": COMMAND_LIMIT, "widths": list(WIDTHS), "rounds": ROUNDS,
        "batches": [], "outcome": "incomplete",
    }
    started = time.perf_counter()
    apk = exe = None
    initial_exe = None
    phase = "windows_runtime"
    try:
        check(os.name == "nt", "The signed runtime requires Windows.")
        requested = args.runtime.resolve(strict=True)
        cwd, exe = verify_checkout(requested.parents[2], RUNTIME_COMMIT)
        check(exe.resolve(strict=True) == requested and exe.name == "a64_runtime.exe",
              "Expected the canonical release executable in the pinned checkout.")
        initial_exe = sha256(exe)
        proof["runtime_exe_sha256"] = initial_exe
        phase = "artifact_pin_before"
        apk = artifact_path(args.fixture)
        proof["apk_pin_before"] = True
        phase = "bounded_soak"
        for width in WIDTHS:
            for round_index in range(1, ROUNDS + 1):
                proof["batches"].append(batch(exe, apk, cwd, width, round_index))
        proof["divergent_interleaving"] = divergent_pair(exe, apk, cwd)
        records = [row for item in proof["batches"] for row in [*item["sessions"], item["fresh"]]]
        records.extend(proof["divergent_interleaving"]["sessions"])
        proof["totals"] = {
            key: sum(record[key] for record in records)
            for key in ("commands", "accepted", "expected_rejections", "unexpected_errors")
        }
        if proof["totals"]["unexpected_errors"] == 0:
            phase = "command_accounting"
            totals = proof["totals"]
            check(totals["commands"] == totals["accepted"] + totals["expected_rejections"],
                  "A completed command was not accounted for.")
        proof["outcome"] = (
            "verified-isolated-host-session-soak" if proof["totals"]["unexpected_errors"] == 0
            else "soak-failed"
        )
    except Exception:
        proof["failure_phase"] = phase
        proof["outcome"] = "soak-failed"
    finally:
        for label, verify in (
            ("apk_pin_after", lambda: require_apk(apk)),
            ("runtime_pin_after", lambda: check(
                sha256(exe) == initial_exe and verify_checkout(exe.parents[2], RUNTIME_COMMIT)[1] == exe,
                "Runtime executable or checkout changed.",
            )),
        ):
            try:
                verify()
            except Exception:
                proof[label] = False
                proof["outcome"] = "soak-failed"
            else:
                proof[label] = True
        proof["wall_ms"] = round((time.perf_counter() - started) * 1000, 3)
        try:
            report = json.dumps(proof, indent=2, ensure_ascii=False) + "\n"
            (args.out / "soak.json").write_text(report, encoding="utf-8")
        except OSError:
            return 1
    return 0 if proof["outcome"] == "verified-isolated-host-session-soak" else 1


if __name__ == "__main__":
    raise SystemExit(main())
