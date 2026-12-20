"""Black-box Windows acceptance probe for the first-party 7K CLI and APKs."""
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
# Reuse bounded anonymous-pipe transport and child cleanup, not the 7J
# launcher, fixture validation, expectations, protocol, or any emulator code.
PIPE = runpy.run_path(str(HERE.parent / "private_service_process" / "probe.py"))
Peer = PIPE["Peer"]
need = PIPE["need"]
RUNTIME = ROOT / "target/release/a64_runtime.exe"
FIXTURES = HERE.parent / "binder_activity"
SIGNED = FIXTURES / "binder-activity-v2.apk"
UNSIGNED = FIXTURES / "binder-activity.apk"
TOKEN = "com.example.binderactivity.IEcho"
CMD = "apk-binder-activity-verified"


def check_inputs():
    pins = json.loads((HERE / "fixture-pins.json").read_text(encoding="utf-8"))
    need(set(pins) == {SIGNED.name, UNSIGNED.name}, "expected exactly two fixture hashes")
    for path in (SIGNED, UNSIGNED):
        need(path.resolve(strict=True) == path and path.is_file(), "fixture unresolved or redirected")
        with path.open("rb") as src:
            raw = src.read(65537)
        need(0 < len(raw) <= 65536 and hashlib.sha256(raw).hexdigest() == pins[path.name],
             f"wrong first-party APK: {path.name}")
    need(RUNTIME.resolve(strict=True) == RUNTIME and RUNTIME.is_file(), "expected project release binary")
    return pins


class Session(Peer):
    def __init__(self, child):
        super().__init__(child)
        self.events = []

    def exact(self, expected):
        got = self.next_line()
        need(got == expected,
             f"PID {self.child.pid}: wanted {expected!r}, got {got!r}; stderr={bytes(self.diagnostic)!r}")
        self.events.append({"out": got})

    def ready(self):
        self.exact(f"READY {self.child.pid}")  # OS handle, not a PID guessed from stdout
        need(self.child.poll() is None, "exited at READY")
        return self.child.pid

    def line(self, cmd):
        self.events.append({"in": cmd})
        self.send((cmd + "\n").encode("ascii"))

    def exchange(self, request, response):
        self.line(request)
        self.exact(response)

    def quit(self):
        self.exchange("QUIT", "BYE")
        return self.finish(success=True)


@contextmanager
def launch(apk):
    need(apk in (SIGNED, UNSIGNED), "only the two owned fixtures are accepted")
    child = subprocess.Popen(
        [str(RUNTIME), CMD, str(apk)], cwd=ROOT, shell=False, close_fds=True,
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        creationflags=subprocess.CREATE_NO_WINDOW, bufsize=0,
    )
    peer = Session(child)
    try:
        peer.start()
        yield peer
    finally:
        peer.cleanup()


def call(seq, n, code=1, token=TOKEN):
    return f"CALL {seq} {code} {token} {n}"


def expected(seq, n):
    # Java int addition in owned EchoBinder, independent of runtime output.
    return f"RESULT {seq} {((n + 7 + 2**31) % 2**32) - 2**31}"


def malformed(name, messages, reason):
    with launch(SIGNED) as peer:
        peer.ready()
        for request, response in messages[:-1]:
            peer.exchange(request, response)
        cmd, unused = messages[-1]
        need(unused is None, "malformed case must end in fatal input")
        peer.line(cmd)
        # No EOF or QUIT: invalid input itself must terminate without RESULT, BYE, etc.
        code = peer.finish(success=False, marker=reason.encode("ascii"))
        return {"case": name, "pid": peer.child.pid, "events": peer.events,
                "exit": code, "stderr": bytes(peer.diagnostic).decode("utf-8").strip()}


def run():
    need(sys.platform == "win32", "Windows subprocess proof only")
    pins = check_inputs()
    with launch(UNSIGNED) as unsigned:
        code = unsigned.finish(success=False, marker=b"NoSigningBlock")
        unsigned_refusal = {"exit": code, "stdout": [], "stderr": bytes(unsigned.diagnostic).decode().strip()}
    with launch(SIGNED) as a, launch(SIGNED) as b:
        a_pid, b_pid = a.ready(), b.ready()
        need(a_pid != b_pid and a.child.poll() is None and b.child.poll() is None,
             "expected distinct simultaneously live Windows processes")
        # Both calls outstanding before either stdout is read.
        a.line(call(1, 35))
        b.line(call(1, 92))
        b.exact(expected(1, 92))
        a.exact(expected(1, 35))
        a.exchange(call(2, 35, token="-"), "REJECT 2 interface")
        a.exchange(call(3, 35, token="wrong.IEcho"), "REJECT 3 interface")
        b.exchange(call(2, 92, code=2), "REJECT 2 code")
        a.exchange("DISCONNECT", "DISCONNECTED")
        a.exchange(call(4, -8), "REJECT 4 disconnected")
        b.exchange(call(3, -7), expected(3, -7))  # unaffected by A's disconnect
        a.exchange("RECONNECT", "RECONNECTED")
        a.exchange(call(5, 2147483647), expected(5, 2147483647))
        a.close_input()
        a_exit = a.finish(success=False, marker=b"unexpected EOF: missing QUIT")
        need(b.child.poll() is None, "EOF on A stopped B")
        b.exchange(call(4, -2147483648), expected(4, -2147483648))
        b_exit = b.quit()
        sessions = [
            {"pid": a_pid, "events": a.events, "exit_after_stdin_eof": a_exit,
             "stderr": bytes(a.diagnostic).decode().strip()},
            {"pid": b_pid, "events": b.events, "exit_after_quit": b_exit},
        ]
    with launch(SIGNED) as fresh:
        fresh.ready()
        fresh.exchange(call(1, -8), expected(1, -8))
        fresh_exit = fresh.quit()
        sessions.append({"pid": fresh.child.pid, "events": fresh.events, "exit_after_quit": fresh_exit})
    negative = [
        malformed("skip_initial_sequence", [(call(2, 35), None)], "out-of-order sequence"),
        malformed("replay_rejected_sequence", [(call(1, 0, token="-"), "REJECT 1 interface"),
                                               (call(1, 35), None)], "out-of-order sequence"),
        malformed("i32_out_of_range", [(call(1, 2147483648), None)], "invalid signed integer"),
        malformed("missing_request", [(f"CALL 1 1 {TOKEN}", None)], "unsupported command or malformed call"),
        malformed("extra_argument", [(call(1, 35) + " extra", None)], "unsupported command or malformed call"),
        malformed("unknown_command", [("UNKNOWN", None)], "unsupported command or malformed call"),
    ]
    with RUNTIME.open("rb") as src:
        runtime_sha = hashlib.file_digest(src, "sha256").hexdigest()
    return {
        "scope": "Owned signed fixture in a modeled Binder/Parcel runtime over Windows anonymous pipes; "
                 "not Android kernel Binder, real framework callbacks, UID isolation, Chrome or Roblox.",
        "completed_utc": datetime.now(timezone.utc).isoformat(), "command": CMD, "runtime_sha256": runtime_sha, "fixture_sha256": pins,
        "two_distinct_concurrent_workers": True, "sessions": sessions,
        "unsigned_refusal": unsigned_refusal, "malformed": negative,
        "all_launched_processes_reaped": True,
    }


if __name__ == "__main__":
    if sys.argv[1:] not in ([], ["--save"]):
        raise SystemExit("usage: py -3 -B fixtures/binder_activity_process/probe.py [--save]")
    report = json.dumps(run(), indent=2, ensure_ascii=True) + "\n"
    if sys.argv[1:] == ["--save"]:
        (HERE / "windows-proof.json").write_text(report, encoding="utf-8")
    print(report, end="")

