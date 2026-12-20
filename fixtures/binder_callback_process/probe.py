"""Independent Windows black-box probe for the fixed owned DEX Binder client."""
import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

from oracle import SIGNED, UNSIGNED, inspect_fixture, require, tamper_literal, wrapped

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
RUNTIME = ROOT / "target/release/a64_runtime.exe"
CMD = "apk-binder-client-verified"
PIPE = runpy.run_path(str(HERE.parent / "binder_activity_process" / "probe.py"))
Session = PIPE["Session"]


def digest(path):
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


@contextmanager
def launch(apk):
    require(apk.resolve(strict=True) == apk and apk.is_file(), "unresolved APK")
    require(apk in (SIGNED, UNSIGNED) or
            (apk.name == "altered-callback.apk" and apk.parent.parent == HERE),
            "only pinned fixtures or the disposable unsigned modification are enabled")
    process = subprocess.Popen(
        [str(RUNTIME), CMD, str(apk)], cwd=ROOT, shell=False, close_fds=True,
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        creationflags=subprocess.CREATE_NO_WINDOW, bufsize=0,
    )
    child = Session(process)
    try:
        child.start()
        yield child
    finally:
        child.cleanup()


def stderr(child):
    return bytes(child.diagnostic).decode("utf-8").strip()


def refuse(apk, marker):
    with launch(apk) as child:
        code = child.finish(success=False, marker=marker)
        return {"exit_code": code, "stdout": [], "stderr": stderr(child)}


def pcs(oracle, case):
    return ",".join(f"{pc:x}" for pc in oracle["paths"][case]["pcs"])


def trip_trace(child, oracle, case="roundtrip"):
    child.exact(f"CLIENTTRACE pcs={pcs(oracle, case)} recycle=reply,request")


def connected(child, oracle):
    value = wrapped(oracle["guest_seed"], oracle)
    child.exact(f"CONNECTED value={value} cb={pcs(oracle, 'connect')}")
    trip_trace(child, oracle)
    return value


def bootstrap(child, oracle):
    pid = child.ready()
    value = connected(child, oracle)
    require(child.sent == 0, "initial callback must happen without host stdin")
    return pid, value


def state(child, seq, value):
    child.exchange(f"STATE {seq}", f"STATE {seq} {value}")


def finished_trip(child, seq, n, oracle):
    child.exact(f"RESULT {seq} {wrapped(n, oracle)}")
    trip_trace(child, oracle)


def summary(child, code, **more):
    return {"pid": child.child.pid, "exit_code": code, "transcript": child.events, **more}


def run(fault=True):
    require(sys.platform == "win32", "Windows process acceptance only")
    require(RUNTIME.resolve(strict=True) == RUNTIME and RUNTIME.is_file(),
            "expected the project release executable")
    oracle, raw = inspect_fixture()
    before = digest(RUNTIME)
    unsigned = refuse(UNSIGNED, b"NoSigningBlock")
    with tempfile.TemporaryDirectory(prefix="reject-control-", dir=HERE) as temp:
        path = Path(temp) / "altered-callback.apk"
        mutated = tamper_literal(raw, oracle, path)
        mutated.update(refuse(path, b"signature verification: DigestMismatch"))

    with launch(SIGNED) as a, launch(SIGNED) as b:
        a_pid, a_value = bootstrap(a, oracle)
        b_pid, b_value = bootstrap(b, oracle)
        require(a_pid != b_pid and a.child.poll() is None and b.child.poll() is None,
                "expected distinct simultaneous Windows children")
        state(a, 1, a_value)
        state(b, 1, b_value)
        a.line("ROUND 2 -23")
        b.line("ROUND 2 92")
        finished_trip(b, 2, 92, oracle)
        finished_trip(a, 2, -23, oracle)
        state(a, 3, a_value)  # changing explicitly supplied input must not overwrite callback field
        a.exchange("DISCONNECT", f"DISCONNECTED value={oracle['reset_value']} cb={pcs(oracle, 'disconnect')}")
        state(a, 4, oracle["reset_value"])
        a.exchange("ROUND 5 -23", "REJECT 5 disconnected")
        state(b, 3, b_value)
        b.line("ROUND 4 2147483647")
        finished_trip(b, 4, 2147483647, oracle)
        a.line("RECONNECT")
        require(connected(a, oracle) == a_value, "unexpected reseeded value")
        state(a, 6, a_value)
        a.line("ROUND 7 -2147483648")
        finished_trip(a, 7, -2147483648, oracle)
        if fault:
            a.exchange("FAULT 8", f"FAULT 8 outcome=illegal-state field={oracle['reset_value']} "
                                  f"cb={pcs(oracle, 'connect_remote')}")
            trip_trace(a, oracle, "roundtrip_false")
            state(a, 9, a_value)  # the failed callback used a fresh scratch connection
            a.line("ROUND 10 12")
            finished_trip(a, 10, 12, oracle)
        a.close_input()
        a_exit = a.finish(success=False, marker=b"unexpected EOF: missing QUIT")
        require(b.child.poll() is None, "closing the A pipe stopped B")
        state(b, 5, b_value)
        b_exit = b.quit()
        sessions = [summary(a, a_exit, stderr=stderr(a)), summary(b, b_exit)]

    rejected = []
    for command in ("ROUND 1 2147483648", "STATE 2"):
        with launch(SIGNED) as child:
            bootstrap(child, oracle)
            child.line(command)
            code = child.finish(success=False)
            rejected.append(summary(child, code, stderr=stderr(child)))
    require(digest(RUNTIME) == before, "release changed during measurement")
    return {
        "scope": "Pinned owned APK in ordinary Windows processes; runtime-reported PCs matched against "
                 "independent DEX reference paths. Not Android framework callbacks, kernel Binder, "
                 "app UID isolation, a physical RemoteException test, Chrome or Roblox.",
        "completed_utc": datetime.now(timezone.utc).isoformat(),
        "release_sha256": before, "command": CMD, "fault_measured": fault,
        "oracle": oracle, "concurrent_children": sessions, "pre_ready_unsigned": unsigned,
        "pre_ready_mutated": mutated, "malformed_or_out_of_order": rejected,
        "bootstrap_host_input_bytes": 0, "all_launched_processes_reaped": True,
    }


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--save", action="store_true", help="save Windows evidence after all checks")
    ap.add_argument("--skip-fault", action="store_true",
                    help="exercise an intermediate build without the optional FAULT command")
    opts = ap.parse_args()
    report = json.dumps(run(fault=not opts.skip_fault), ensure_ascii=True, indent=2) + "\n"
    if opts.save:
        (HERE / "windows-proof.json").write_text(report, encoding="utf-8")
    print(report, end="")
