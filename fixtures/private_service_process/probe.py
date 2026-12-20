"""Fixed owned-fixture proof: verified DEX helper in Windows subprocesses."""

from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import queue
import subprocess
import sys
import threading
import time


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
RUNTIME = ROOT / "target/release/a64_runtime.exe"
APK_DIR = ROOT / "fixtures/private_service"
SIGNED = APK_DIR / "private-service-v2.apk"
UNSIGNED = APK_DIR / "private-service.apk"
PINS = {
    SIGNED: "379ed615c79218b0fe614db2bafe3b72660faf4ef0308c4a20521c619f1bf0ed",
    UNSIGNED: "12c89de1838f29bfe9032117d766f1c6dfa5623824b2bc4caa4635579199c414",
}
CLASS = "com.example.privateservice.EchoService"
PROCESS_NAME = "com.example.privateservice:worker"
DEADLINE = 4.0
IDLE_DEADLINE = 0.15
STREAM_CAP = 1024
LINE_CAP = 160              # READY includes the expanded class and process labels.
SEND_CAP = 256              # Whole lifetime, including fixed oversized-message control.
EOF = object()


def need(ok, error):
    if not ok:
        raise AssertionError(error)


def check_fixture(path):
    need(path in PINS and path.resolve(strict=True) == path and path.is_file(),
         f"missing or redirected fixture: {path}")
    with path.open("rb") as f:
        raw = f.read(65537)
    need(0 < len(raw) <= 65536 and hashlib.sha256(raw).hexdigest() == PINS[path],
         f"wrong fixed archive: {path.name}")


def until(deadline):
    return max(0, deadline - time.monotonic())


class Peer:
    def __init__(self, child):
        self.child = child
        self.inbox = queue.Queue()
        self.diagnostic = bytearray()
        self.failures = queue.SimpleQueue()
        self.workers = []
        self.sent = 0

    def spawn_thread(self, target, *args):
        worker = threading.Thread(target=target, args=args, daemon=True)
        worker.start()
        self.workers.append(worker)
        return worker

    def pump(self, pipe, protocol):
        count = 0
        pending = b""
        try:
            while True:
                chunk = os.read(pipe.fileno(), min(128, STREAM_CAP - count + 1))
                if not chunk:
                    need(not pending, "truncated output line")
                    return
                count += len(chunk)
                need(count <= STREAM_CAP, f"{'stdout' if protocol else 'stderr'} exceeded cap")
                if not protocol:
                    self.diagnostic.extend(chunk)
                    continue
                *lines, pending = (pending + chunk).split(b"\n")
                need(len(pending) <= LINE_CAP and all(len(line) <= LINE_CAP for line in lines),
                     "stdout line exceeded cap")
                for line in lines:
                    line = line.removesuffix(b"\r")
                    need(line and all(0x20 <= octet <= 0x7e for octet in line), "invalid stdout line")
                    self.inbox.put(line.decode("ascii"))
        except (OSError, AssertionError) as exc:
            self.failures.put(exc)
        finally:
            pipe.close()
            if protocol:
                self.inbox.put(EOF)

    def start(self):
        self.spawn_thread(self.pump, self.child.stdout, True)
        self.spawn_thread(self.pump, self.child.stderr, False)

    def verify_io(self):
        try:
            failure = self.failures.get_nowait()
        except queue.Empty:
            return
        raise AssertionError(f"child {self.child.pid} pipe failed: {failure}") from failure

    def next_line(self, timeout=DEADLINE):
        self.verify_io()
        try:
            value = self.inbox.get(timeout=timeout)
        except queue.Empty as exc:
            self.verify_io()
            raise TimeoutError(f"no stdout line within deadline for child {self.child.pid}") from exc
        self.verify_io()
        return value

    def expect(self, wanted):
        got = self.next_line()
        need(got == wanted, f"child {self.child.pid}: wanted {wanted!r}, got {got!r}")

    def ready(self):
        pid = self.child.pid   # OS-reported from CreateProcess, not derived from the pipe.
        self.expect(f"READY {pid} {CLASS} {PROCESS_NAME}")
        need(self.child.poll() is None, "worker did not remain alive after READY")
        return pid

    def send(self, data):
        need(0 < len(data) <= SEND_CAP - self.sent, "parent input exceeded fixture budget")
        self.sent += len(data)
        returned = queue.Queue(maxsize=1)

        def write():
            try:
                n = self.child.stdin.write(data)
                returned.put(n)
            except OSError as exc:
                returned.put(exc)

        writer = self.spawn_thread(write)
        try:
            result = returned.get(timeout=DEADLINE)
        except queue.Empty as exc:
            raise TimeoutError("child stdin write timed out") from exc
        need(result == len(data), f"unsuccessful child stdin write: {result!r}")
        writer.join(DEADLINE)
        need(not writer.is_alive(), "pipe writer did not finish")

    def close_input(self):
        self.child.stdin.close()

    def finish(self, success, marker=None):
        end = time.monotonic() + DEADLINE
        code = self.child.wait(timeout=until(end))
        for worker in self.workers:
            worker.join(until(end))
            need(not worker.is_alive(), "pipe I/O did not finish")
        self.verify_io()
        self.expect(EOF)
        need(self.inbox.empty(), "data appeared after EOF")
        diag = bytes(self.diagnostic)
        if success:
            need(code == 0 and not diag, f"unexpected child failure ({code}): {diag!r}")
        else:
            need(code > 0 and diag and (marker is None or marker in diag),
                 f"child did not fail as expected ({code}): {diag!r}")
        return code

    def quit(self):
        self.send(b"QUIT\n")
        self.expect("BYE")
        return self.finish(success=True)

    def cleanup(self):
        # This handle belongs only to the Popen child we launched. Never signal by PID/name.
        if self.child.poll() is None:
            self.child.terminate()
        self.child.wait(timeout=DEADLINE)
        for worker in self.workers:
            worker.join(DEADLINE)
            need(not worker.is_alive(), "child pipe thread still live after process exit")
        for pipe in (self.child.stdin, self.child.stdout, self.child.stderr):
            if not pipe.closed:
                pipe.close()


@contextmanager
def spawn(path):
    check_fixture(path)
    child = subprocess.Popen(
        [str(RUNTIME), "apk-service-worker-verified", str(path)],
        cwd=ROOT, shell=False, creationflags=subprocess.CREATE_NO_WINDOW,
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        close_fds=True, bufsize=0,
    )
    peer = Peer(child)
    try:
        peer.start()
        yield peer
    finally:
        peer.cleanup()


def no_idle_output(peer):
    try:
        peer.next_line(timeout=IDLE_DEADLINE)
    except TimeoutError:
        need(peer.child.poll() is None, "idle timeout was a disguised child exit")
        return
    raise AssertionError("idle worker unexpectedly produced stdout")


def run():
    need(sys.platform == "win32", "requires Windows")
    need(RUNTIME.resolve(strict=True) == RUNTIME and RUNTIME.is_file(),
         "trusted local release executable required")
    with spawn(UNSIGNED) as unsigned:
        rejected_unsigned = unsigned.finish(success=False, marker=b"NoSigningBlock")

    with spawn(SIGNED) as a, spawn(SIGNED) as b:
        pid_a, pid_b = a.ready(), b.ready()
        need(pid_a != pid_b and a.child.poll() is None and b.child.poll() is None,
             "two distinct simultaneously live subprocesses required")
        no_idle_output(a)
        # Send both batches before receiving, so strict sequence/order is checked per pipe.
        a.send(b"CALL 1 35\nCALL 2 -12\n")
        b.send(b"CALL 1 92\nCALL 2 -7\n")
        a.expect("RESULT 1 42")
        b.expect("RESULT 1 99")
        a.expect("RESULT 2 -5")
        b.expect("RESULT 2 0")
        # Simulate input disconnection without sending QUIT while the other child stays live.
        a.close_input()
        disconnected = a.finish(success=False, marker=b"unexpected EOF: missing QUIT")
        need(b.child.poll() is None, "disconnect unexpectedly stopped the other subprocess")
        with spawn(SIGNED) as restarted:
            pid_restart = restarted.ready()
            need(pid_restart not in (pid_a, pid_b), "restart did not produce a distinct observed PID")
            restarted.send(b"CALL 1 35\n")
            restarted.expect("RESULT 1 42")
            restart_exit = restarted.quit()
        b.send(b"CALL 3 35\n")
        b.expect("RESULT 3 42")
        exit_b = b.quit()

    invalid = {}
    for name, message, marker in (
        ("i32_out_of_range", b"CALL 1 2147483648\nCALL 1 35\n", b"invalid signed integer"),
        ("unknown_command", b"BOGUS 1 35\nCALL 1 35\n", b"unsupported method"),
        ("bad_sequence", b"CALL 2 35\nCALL 1 35\n", b"out-of-order sequence"),
        ("oversized_unterminated_line", b"CALL 1 " + b"0" * 80, b"malformed or overlength line"),
    ):
        with spawn(SIGNED) as peer:
            pid = peer.ready()
            peer.send(message)
            # Keep stdin connected during the check: EOF must not account for refusal.
            invalid[name] = {"pid": pid, "exit": peer.finish(success=False, marker=marker),
                             "stdout_after_ready": False, "reason": marker.decode("ascii")}

    return {
        "scope": "Verified owned DEX helper in normal Windows subprocesses; not Android Service or Binder",
        "transport": "two redirected anonymous pipes per child for protocol stdin/stdout",
        "hidden_window": True,
        "fixed_inputs_sha256": {p.name: h for p, h in PINS.items()},
        "manifest_service": CLASS, "manifest_private_process": PROCESS_NAME,
        "distinct_and_concurrent": True, "idle_read_timeout_seconds": IDLE_DEADLINE,
        "unsigned_rejection": {"exit": rejected_unsigned, "no_ready": True, "reason": "NoSigningBlock"},
        "workers": {
            "A": {"pid": pid_a, "exit_after_disconnect": disconnected,
                  "calls_seq_request_result": [[1, 35, 42], [2, -12, -5]]},
            "B": {"pid": pid_b, "exit_after_quit": exit_b,
                  "calls_seq_request_result": [[1, 92, 99], [2, -7, 0], [3, 35, 42]]},
            "restarted_A": {"pid": pid_restart, "exit_after_quit": restart_exit,
                            "calls_seq_request_result": [[1, 35, 42]]},
        },
        "rejected_protocol": invalid,
        "all_owned_children_reaped": True,
    }


if __name__ == "__main__":
    if sys.argv[1:] not in ([], ["--save"]):
        raise SystemExit("usage: python -B fixtures/private_service_process/probe.py [--save]")
    report = json.dumps(run(), indent=2) + "\n"
    if sys.argv[1:] == ["--save"]:
        (HERE / "windows-proof.json").write_text(report, encoding="utf-8")
    print(report, end="")
