"""Bounded Windows soak for four independent owned signed-click APK CLI sessions."""

from contextlib import ExitStack
import ctypes as ct
from ctypes import wintypes as wt
from pathlib import Path
import hashlib
import json
import queue
import subprocess
import sys
import threading
import time


if sys.platform != "win32" or ct.sizeof(ct.c_void_p) != 8:
    raise SystemExit("requires 64-bit Windows Python")

ROOT = Path(__file__).resolve().parents[2]
EXE = ROOT / "target/release/a64_runtime.exe"
APK = ROOT / "fixtures/signed_click/signed-click.apk"
APK_HASH = "8e9c96470a905499553e3f3604d29a57cda50b85a01f2df52d438862c766acd8"
SYSTEM32 = 0x800
IDLE = 25.0
REPLY_TIMEOUT = 4.0
CHILD_CAP = 4
CMD_CAP = 32
LINE_LIMIT = 96
EOF = object()


def require(condition, why):
    if not condition:
        raise RuntimeError(why)


def bind(dll, name, result, *args):
    fn = getattr(dll, name)
    fn.restype, fn.argtypes = result, args
    return fn


class ProcessMemory(ct.Structure):
    _fields_ = [("cb", wt.DWORD), ("PageFaultCount", wt.DWORD)] + [
        (name, ct.c_size_t) for name in (
            "PeakWorkingSetSize", "WorkingSetSize", "QuotaPeakPagedPoolUsage",
            "QuotaPagedPoolUsage", "QuotaPeakNonPagedPoolUsage",
            "QuotaNonPagedPoolUsage", "PagefileUsage", "PeakPagefileUsage",
        )
    ]


class WindowsCounters:
    """Observe only handles obtained for our still-running direct children."""
    def __init__(self):
        try:
            sys32 = ct.WinDLL("kernel32.dll", use_last_error=True, winmode=SYSTEM32)
            self.open = bind(sys32, "OpenProcess", wt.HANDLE, wt.DWORD, wt.BOOL, wt.DWORD)
            self.close = bind(sys32, "CloseHandle", wt.BOOL, wt.HANDLE)
            self.times = bind(sys32, "GetProcessTimes", wt.BOOL, wt.HANDLE,
                              *([ct.POINTER(wt.FILETIME)] * 4))
            self.memory = bind(sys32, "K32GetProcessMemoryInfo", wt.BOOL, wt.HANDLE,
                               ct.POINTER(ProcessMemory), wt.DWORD)
        except (OSError, AttributeError) as e:
            self.unavailable = type(e).__name__
        else:
            self.unavailable = None

    def sample(self, child):
        require(child.poll() is None, f"owned child {child.pid} exited before sampling")
        if self.unavailable:
            return {"unavailable": self.unavailable}
        handle = self.open(0x0410, False, child.pid)  # QUERY_INFORMATION + VM_READ
        if not handle:
            return {"unavailable": f"owned OpenProcess Win32 error {ct.get_last_error()}"}
        try:
            result = {}
            created, exited, kernel, user = (wt.FILETIME() for _ in range(4))
            if self.times(handle, *(ct.byref(t) for t in (created, exited, kernel, user))):
                result["cpu_100ns"] = sum((int(t.dwHighDateTime) << 32) | int(t.dwLowDateTime)
                                          for t in (kernel, user))
            else:
                result["cpu_unavailable"] = ct.get_last_error()
            pm = ProcessMemory()
            pm.cb = ct.sizeof(pm)
            if self.memory(handle, ct.byref(pm), pm.cb):
                result["working_set_bytes"] = pm.WorkingSetSize
            else:
                result["working_set_unavailable"] = ct.get_last_error()
            return result
        finally:
            self.close(handle)


class Session:
    def __init__(self, index, begin):
        self.index, self.begin = index, begin
        self.expected, self.paused, self.commands = 0, False, 0
        self.events = []
        self.packets = queue.Queue(maxsize=CMD_CAP + 2)
        self.stderr = b""
        self.process = subprocess.Popen(
            [str(EXE), "apk-click-session-verified", str(APK)],
            cwd=ROOT, shell=False, creationflags=subprocess.CREATE_NO_WINDOW,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            bufsize=0,
        )
        self.reader = threading.Thread(target=self._read_stdout, daemon=True)
        self.errors = threading.Thread(target=self._read_stderr, daemon=True)
        self.reader.start()
        self.errors.start()

    def __enter__(self):
        return self

    def _read_stdout(self):
        try:
            for _ in range(CMD_CAP + 1):
                line = self.process.stdout.readline(LINE_LIMIT + 1)
                if not line:
                    self.packets.put_nowait(EOF)
                    return
                if len(line) > LINE_LIMIT or not line.endswith(b"\n"):
                    self.packets.put_nowait(RuntimeError("invalid bounded fixture reply"))
                    return
                self.packets.put_nowait(line)
            self.packets.put_nowait(RuntimeError("too many child replies"))
        except OSError as exc:
            self.packets.put_nowait(exc)

    def _read_stderr(self):
        try:
            chunks = bytearray()
            while len(chunks) < 4096:
                part = self.process.stderr.read(4096 - len(chunks))
                if not part:
                    break
                chunks.extend(part)
                self.stderr = bytes(chunks)
        except OSError:
            pass

    def _verify(self, command, outcome):
        expected = f"label={self.expected} outcome={outcome}".encode("ascii")
        try:
            packet = self.packets.get(timeout=REPLY_TIMEOUT)
        except queue.Empty:
            raise RuntimeError(f"session {self.index}: timeout on {command}") from None
        if packet is EOF:
            self.errors.join(0.2)
            raise RuntimeError(f"session {self.index}: unexpected exit on {command}: {self.stderr!r}")
        if isinstance(packet, Exception):
            raise packet
        require(packet in (expected + b"\n", expected + b"\r\n"),
                f"session {self.index} {command}: expected {expected!r}, got {packet!r}")
        self.events.append({"event": command, "label": self.expected, "outcome": outcome,
                            "monotonic_offset_s": round(time.monotonic() - self.begin, 5)})

    def initial(self):
        self._verify("initial", "initial")

    def _write(self, event):
        require(self.process.poll() is None, f"session {self.index}: child no longer running")
        require(self.commands < CMD_CAP, f"session {self.index}: command cap")
        self.commands += 1
        wire = event.encode("ascii") + b"\n"
        require(self.process.stdin.write(wire) == len(wire), "short fixture pipe write")

    def run(self, event):
        if event == "pause":
            self.paused = True
            outcome = "paused"
        elif event == "resume":
            self.paused = False
            outcome = "resumed"
        elif event in ("click", "other") and self.paused:
            outcome = "dropped_paused"
        elif event == "other":
            outcome = "wrong_view"
        elif event == "click":
            self.expected += 1
            outcome = "published"
        else:
            raise ValueError("unexpected owned event")
        self._write(event)
        self._verify(event, outcome)

    def assert_idle(self):
        require(self.process.poll() is None and self.packets.empty(),
                f"session {self.index} did not stay alive and quiet during idle")

    def finish(self):
        self._write("quit")
        self.process.stdin.close()
        require(self.process.wait(timeout=REPLY_TIMEOUT) == 0, "child exit status failed")
        self.reader.join(1)
        self.errors.join(1)
        require(not self.reader.is_alive() and not self.errors.is_alive(), "child I/O did not terminate")
        require(self.packets.get_nowait() is EOF and self.packets.empty(), "output after quit")
        require(not self.stderr, f"child rendered unexpected diagnostics: {self.stderr!r}")

    def __exit__(self, *_):
        if self.process.poll() is None:
            self.process.kill()  # Direct child from this fixture only, never a process search.
            self.process.wait(timeout=REPLY_TIMEOUT)
        self.reader.join(1)
        self.errors.join(1)
        for fp in (self.process.stdin, self.process.stdout, self.process.stderr):
            fp.close()


def sample(counters, sessions):
    return [counters.sample(s.process) for s in sessions]


def run():
    require(EXE.is_file() and EXE.resolve(strict=True) == EXE, "missing canonical local release CLI")
    require(APK.is_file() and APK.resolve(strict=True) == APK, "missing canonical owned APK fixture")
    with APK.open("rb") as source:
        raw = source.read(8337)
    require(len(raw) == 8336 and hashlib.sha256(raw).hexdigest() == APK_HASH, "wrong pinned APK")
    begin = time.monotonic()
    counters = WindowsCounters()
    with ExitStack() as owned:
        sessions = [owned.enter_context(Session(i, begin)) for i in range(CHILD_CAP)]
        require(len({s.process.pid for s in sessions}) == CHILD_CAP, "not four independent children")
        for s in sessions:
            s.initial()
        for i, s in enumerate(sessions):
            for _ in range(2 * i):
                s.run("click")
        require([s.expected for s in sessions] == [0, 2, 4, 6], "bad prime labels")
        before = sample(counters, sessions)
        start_idle = time.monotonic()
        counts_before_idle = [s.commands for s in sessions]
        # No fixture command is sent during this entire interval.
        while (left := start_idle + IDLE - time.monotonic()) > 0:
            time.sleep(min(left, 1.0))
            for s in sessions:
                s.assert_idle()
        idle_seconds = time.monotonic() - start_idle
        require(IDLE <= idle_seconds <= 30.0, f"unexpected monotonic idle duration {idle_seconds}")
        require(counts_before_idle == [s.commands for s in sessions], "commands sent during idle")
        after = sample(counters, sessions)
        for s in sessions:
            s.run("other")  # Verify the prior label without incrementing it.
        idle_labels = [s.events[-1]["label"] for s in sessions]
        require(idle_labels == [0, 2, 4, 6], "labels mixed or changed while idle")

        active_start = time.monotonic()
        sessions[0].run("pause")
        for roundno, order in enumerate(((1, 2, 3), (3, 1, 2), (2, 3, 1))):
            for i in order:
                time.sleep(0.22)
                sessions[i].run("click")
            if roundno < 2:
                time.sleep(0.22)
                sessions[0].run("click")
        time.sleep(0.22)
        sessions[0].run("resume")
        for _ in range(2):
            time.sleep(0.22)
            sessions[0].run("click")
        for s in sessions:
            time.sleep(0.22)
            s.run("other")
        active_seconds = time.monotonic() - active_start
        final = sample(counters, sessions)
        labels = [s.events[-1]["label"] for s in sessions]
        require(labels == [2, 5, 7, 9], "final labels shared or wrong")
        dropped = [e for e in sessions[0].events if e["outcome"] == "dropped_paused"]
        require(len(dropped) == 2 and all(r["label"] == 0 for r in dropped), "pause gate failed")
        for s in sessions:
            s.finish()
        require(all(s.process.returncode == 0 for s in sessions), "child still running")
        rows = []
        for i, s in enumerate(sessions):
            cpu0, cpu1 = before[i].get("cpu_100ns"), after[i].get("cpu_100ns")
            idle_cpu_ms = None if cpu0 is None or cpu1 is None else (cpu1 - cpu0) / 10_000
            require(idle_cpu_ms is None or idle_cpu_ms >= 0, "owned process CPU time moved backwards")
            rows.append({
                "session": i, "owned_pid": s.process.pid,
                "commands_including_quit": s.commands, "exit_code": s.process.returncode,
                "idle_cpu_ms": idle_cpu_ms,
                "before_idle_counters": before[i], "after_idle_counters": after[i],
                "after_active_counters": final[i], "events": s.events,
            })
    return {
        "scope": "owned signed D8 fixture only; no Android, graphics, Roblox or FPS",
        "apk_sha256": APK_HASH, "peak_simultaneous_children": CHILD_CAP,
        "idle_seconds": round(idle_seconds, 5), "commands_during_idle": 0,
        "idle_labels": idle_labels, "final_labels": labels,
        "active_staggered_seconds": round(active_seconds, 5),
        "paused_clicks_dropped": len(dropped), "all_children_exited_cleanly": True,
        "wall_seconds": round(time.monotonic() - begin, 5), "sessions": rows,
    }


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
