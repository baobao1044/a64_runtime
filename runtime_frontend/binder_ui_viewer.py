"""Local Tk preview for the one pinned signed Binder UI fixture (no Android OS)."""

from __future__ import annotations

import hashlib
import queue
import re
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
EXE = PROJECT_ROOT / "target" / "release" / "a64_runtime.exe"
APK = PROJECT_ROOT / "fixtures" / "binder_ui" / "binder-ui-v2.apk"
APK_SHA256 = "74a50fcc9adb71aba304c672c4892e4e7f49f4cda0a7e8ddb83d39b09f8dfe16"
APK_LIMIT = 128 * 1024
WORKER_ARGS = ("apk-binder-ui-verified", str(APK))
COMMANDS = frozenset(("CLICK", "STATE", "DISCONNECT", "RECONNECT"))
COMMAND_LIMIT = 48  # Matches the signed-fixture worker; QUIT is still allowed.
LINE_LIMIT = 192
STARTUP_TIMEOUT = 8.0
COMMAND_TIMEOUT = 3.0
QUIT_TIMEOUT = 1.5
SCAN_MS = 25

_INT = r"(?:0|-?[1-9][0-9]{0,9})"
_FRAME = re.compile(rf"FRAME (boot|[1-9][0-9]?) text=({_INT}) callback=({_INT}) taps=({_INT})")
_READY = re.compile(r"READY ([1-9][0-9]{0,9})")
_PC = r"(?:0|[1-9a-f][0-9a-f]{0,3})"
_TRACE = re.compile(rf"UITRACE ([1-9][0-9]?) click=({_PC}(?:,{_PC})*) render=({_PC}(?:,{_PC})*)")


class ProtocolError(RuntimeError):
    """The local worker failed or did not supply a complete expected reply."""


@dataclass(frozen=True)
class Frame:
    sequence: str
    text: str
    callback: int
    taps: int


@dataclass(frozen=True)
class Reply:
    command: str
    frame: Frame | None = None
    trace: str | None = None


def parse_frame(line: str, sequence: str) -> Frame:
    match = _FRAME.fullmatch(line)
    if match is None or match[1] != sequence:
        raise ProtocolError(f"Expected FRAME {sequence}.")
    text, callback, taps = match.group(2, 3, 4)
    if not all(-(1 << 31) <= int(n) < (1 << 31) for n in (text, callback, taps)):
        raise ProtocolError("FRAME integer is outside the signed 32-bit range.")
    return Frame(sequence, text, int(callback), int(taps))


def _verify_fixture() -> None:
    with APK.open("rb") as file:
        contents = file.read(APK_LIMIT + 1)
    if len(contents) > APK_LIMIT or hashlib.sha256(contents).hexdigest() != APK_SHA256:
        raise ProtocolError("The local signed Binder UI fixture does not match its pinned hash.")


class _Protocol:
    """Synchronous protocol used off the Tk thread; one bounded pipe reader."""

    def __init__(self, process: subprocess.Popen[bytes], timeout: float = COMMAND_TIMEOUT):
        self.process = process
        self.timeout = timeout
        self.sequence = 1
        self.sent = 0
        self.started = False
        self.bound = False
        self.closed = False
        self._lines: queue.Queue[str] = queue.Queue(maxsize=16)
        self._stopped = threading.Event()
        self._read_error: str | None = None
        self._reader = threading.Thread(target=self._receive, name="binder-ui pipe", daemon=True)
        self._reader.start()

    @classmethod
    def launch(cls) -> _Protocol:
        _verify_fixture()
        if not EXE.is_file():
            raise ProtocolError("The local release executable is missing. Build the release target first.")
        return cls(subprocess.Popen(
            [str(EXE), *WORKER_ARGS],
            cwd=PROJECT_ROOT,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            bufsize=0,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        ))

    def _receive(self) -> None:
        try:
            assert self.process.stdout is not None
            while True:
                raw = self.process.stdout.readline(LINE_LIMIT + 1)
                if not raw:
                    break
                if len(raw) > LINE_LIMIT or not raw.endswith(b"\n"):
                    raise ProtocolError("Truncated or overlength worker response.")
                payload = raw[:-1].removesuffix(b"\r")
                if not payload or not all(32 <= value <= 126 for value in payload):
                    raise ProtocolError("Worker response was not plain ASCII.")
                self._lines.put_nowait(payload.decode("ascii"))
        except queue.Full:
            self._read_error = "The worker sent too many unexpected responses."
        except (OSError, ProtocolError) as exc:
            self._read_error = str(exc)
        finally:
            self._stopped.set()

    def _read(self, deadline: float) -> str:
        while True:
            if self._read_error is not None:
                raise ProtocolError(self._read_error)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ProtocolError("The worker did not respond before the timeout.")
            try:
                return self._lines.get(timeout=min(remaining, 0.05))
            except queue.Empty:
                if self._stopped.is_set() and self._lines.empty():
                    raise ProtocolError("The worker closed its output before a complete reply.") from None

    def _send(self, line: str) -> None:
        if self.process.poll() is not None:
            raise ProtocolError("The worker has exited.")
        try:
            assert self.process.stdin is not None
            data = line.encode("ascii") + b"\n"
            if self.process.stdin.write(data) != len(data):
                raise ProtocolError("Could not send the complete worker command.")
            self.process.stdin.flush()
        except (OSError, ValueError) as exc:
            raise ProtocolError("Could not write to the worker.") from exc

    def startup(self, timeout: float = STARTUP_TIMEOUT) -> Frame:
        if self.started or self.closed:
            raise ProtocolError("Worker startup was already consumed.")
        deadline = time.monotonic() + timeout
        ready = _READY.fullmatch(self._read(deadline))
        if ready is None or int(ready[1]) != self.process.pid:
            raise ProtocolError("Unexpected READY response or worker process ID.")
        frame = parse_frame(self._read(deadline), "boot")
        self.started = True
        self.bound = True
        return frame

    def command(self, command: str) -> Reply:
        if not self.started or self.closed:
            raise ProtocolError("The worker is not ready.")
        if command not in COMMANDS:
            raise ProtocolError("Unsupported viewer command.")
        if self.sent >= COMMAND_LIMIT:
            raise ProtocolError("This preview reached its command limit. Reopen it to try again.")
        if (command == "DISCONNECT" and not self.bound) or (command == "RECONNECT" and self.bound):
            raise ProtocolError("That connection transition is not available.")

        sequenced = command in {"CLICK", "STATE"}
        seq = str(self.sequence)
        deadline = time.monotonic() + self.timeout
        self._send(f"{command} {seq}" if sequenced else command)
        self.sent += 1
        line = self._read(deadline)
        if sequenced:
            frame = parse_frame(line, seq)
            trace = None
            if command == "CLICK":
                receipt = self._read(deadline)
                match = _TRACE.fullmatch(receipt)
                if match is None or match[1] != seq:
                    raise ProtocolError(f"Expected UITRACE {seq} for the returned frame.")
                trace = receipt
            self.sequence += 1
            return Reply(command, frame, trace)

        expected = "DISCONNECTED" if command == "DISCONNECT" else "RECONNECTED"
        if line != expected:
            raise ProtocolError(f"Expected {expected} from the worker.")
        self.bound = command == "RECONNECT"
        return Reply(command)

    def close(self, graceful: bool = False) -> None:
        """Attempt protocol QUIT, then always stop and reap this one child."""
        if self.closed:
            return
        self.closed = True
        clean = False
        try:
            if graceful and self.started and self.process.poll() is None:
                deadline = time.monotonic() + QUIT_TIMEOUT
                self._send("QUIT")
                if self._read(deadline) != "BYE":
                    raise ProtocolError("Expected BYE on shutdown.")
                if self.process.wait(timeout=max(0.01, deadline - time.monotonic())) != 0:
                    raise ProtocolError("The worker reported a failed shutdown.")
                clean = True
        finally:
            if self.process.poll() is None:
                self.process.terminate()
                try:
                    self.process.wait(timeout=0.5)
                except subprocess.TimeoutExpired:
                    self.process.kill()
                    self.process.wait(timeout=1.0)
            self._reader.join(timeout=0.5)
            if self.process.stdin is not None:
                self.process.stdin.close()
            if self.process.stdout is not None:
                self.process.stdout.close()
        if graceful and self.started and not clean:
            raise ProtocolError("The worker stopped before acknowledging QUIT.")


@dataclass(frozen=True)
class Notice:
    kind: str
    frame: Frame | None = None
    reply: Reply | None = None
    text: str | None = None


class Controller:
    """Tk-facing controller. All subprocess work takes place off the main thread."""

    def __init__(self):
        self.commands: queue.Queue[str] = queue.Queue(maxsize=1)
        self.notices: queue.Queue[Notice] = queue.Queue(maxsize=COMMAND_LIMIT + 5)
        self._finish = threading.Event()
        self._thread = threading.Thread(target=self._work, name="binder-ui coordinator")

    def start(self) -> None:
        self._thread.start()

    def submit(self, command: str) -> bool:
        if self._finish.is_set() or command not in COMMANDS:
            return False
        try:
            self.commands.put_nowait(command)
            return True
        except queue.Full:
            return False

    def close(self) -> None:
        self._finish.set()

    def join(self, timeout: float | None = None) -> None:
        self._thread.join(timeout)

    def _work(self) -> None:
        protocol = None
        healthy = False
        try:
            protocol = _Protocol.launch()
            frame = protocol.startup()
            healthy = True
            self.notices.put_nowait(Notice("boot", frame=frame))
            while not self._finish.is_set():
                if protocol.process.poll() is not None:
                    raise ProtocolError("The preview worker exited unexpectedly.")
                if protocol._read_error is not None:
                    raise ProtocolError(protocol._read_error)
                try:
                    command = self.commands.get(timeout=0.05)
                except queue.Empty:
                    continue
                reply = protocol.command(command)
                self.notices.put_nowait(Notice("reply", reply=reply))
                if protocol.sent == COMMAND_LIMIT:
                    self.notices.put_nowait(Notice("limit", text="Session limit reached. Reopen to start over."))
                    break
        except (OSError, ProtocolError, queue.Full) as exc:
            healthy = False
            self.notices.put_nowait(Notice("error", text=str(exc)))
        finally:
            try:
                if protocol is not None:
                    protocol.close(graceful=healthy)
            except (OSError, ProtocolError, subprocess.TimeoutExpired) as exc:
                self.notices.put_nowait(Notice("error", text=str(exc)))
            finally:
                self._finish.set()
                self.notices.put_nowait(Notice("closed"))


def launch() -> None:
    import tkinter as tk
    from tkinter import ttk

    root = tk.Tk()
    root.title("A64 Runtime | Binder Button")
    root.geometry("510x355")
    root.minsize(490, 335)
    bg, panel, ink, muted, accent = "#10171c", "#1b272e", "#edf7f6", "#acc2c3", "#90edcf"
    root.configure(background=bg)
    controller = Controller()
    closing = False
    finished = False
    connected = False
    active = False
    busy = True
    displayed: Frame | None = None

    page = tk.Frame(root, background=bg, padx=25, pady=22)
    page.pack(fill="both", expand=True)
    tk.Label(page, text="Binder Button", font=("Segoe UI", 19, "bold"),
             background=bg, foreground=ink).pack(anchor="w")
    tk.Label(page, text="One local, signed guest fixture", font=("Segoe UI", 10),
             background=bg, foreground=muted).pack(anchor="w", pady=(0, 16))
    stage = tk.Frame(page, background=panel, padx=22, pady=15)
    stage.pack(fill="both", expand=True)
    tk.Label(stage, text="GUEST BUTTON", font=("Segoe UI", 9, "bold"),
             background=panel, foreground=muted).pack(anchor="w")
    guest_text = tk.StringVar()
    status = tk.StringVar(value="Starting the local guest…")

    def submit(command: str) -> None:
        nonlocal busy
        if closing or busy or not active:
            return
        if controller.submit(command):
            busy = True
            refresh()
            status.set("Waiting for the guest…" if command == "CLICK" else "Waiting for the worker…")

    guest = tk.Button(stage, textvariable=guest_text, command=lambda: submit("CLICK"),
                      font=("Segoe UI", 27, "bold"), height=1, width=10, relief="flat",
                      borderwidth=0, background=accent, activebackground="#b3f9e3",
                      foreground=bg, activeforeground=bg, disabledforeground="#345b56",
                      takefocus=True, cursor="hand2")
    guest.pack(expand=True, pady=(2, 10))
    tk.Label(stage, textvariable=status, background=panel, foreground=muted,
             font=("Segoe UI", 9), wraplength=370, justify="left").pack(anchor="w")
    strip = tk.Frame(page, background=bg)
    strip.pack(fill="x", pady=(10, 0))
    lifecycle = ttk.Button(strip, command=lambda: submit("DISCONNECT" if connected else "RECONNECT"))
    lifecycle.pack(side="left")
    snapshot = ttk.Button(strip, text="Read state", command=lambda: submit("STATE"))
    snapshot.pack(side="left", padx=8)
    tk.Label(strip, text="Windows preview · not Android", background=bg, foreground=muted,
             font=("Segoe UI", 9)).pack(side="right")

    def refresh() -> None:
        state = "normal" if active and not busy and not closing else "disabled"
        guest.configure(state=state)
        lifecycle.configure(state=state, text="Disconnect" if connected else "Reconnect")
        snapshot.configure(state=state)

    def show_frame(frame: Frame) -> None:
        nonlocal displayed
        displayed = frame
        # This is the only write to the guest Button text: no host arithmetic,
        # hard-coded default, or inferred text after connection transitions.
        guest_text.set(frame.text)
        status.set(f"Callback value: {frame.callback}   •   Guest taps: {frame.taps}")

    def tick() -> None:
        nonlocal active, connected, busy, finished
        while True:
            try:
                event = controller.notices.get_nowait()
            except queue.Empty:
                break
            if event.kind == "boot" and event.frame is not None:
                connected, active, busy = True, True, False
                show_frame(event.frame)
                guest.focus_set()
            elif event.kind == "reply" and event.reply is not None:
                busy = False
                if event.reply.frame is not None:
                    show_frame(event.reply.frame)
                else:
                    connected = event.reply.command == "RECONNECT"
                    status.set(("Connected" if connected else "Disconnected") +
                               (". Guest label is unchanged." if displayed is not None else "."))
            elif event.kind in {"error", "limit"}:
                active = False
                status.set(event.text or "The worker stopped.")
            elif event.kind == "closed":
                active, finished = False, True
                if closing:
                    root.destroy()
                    return
        refresh()
        root.after(SCAN_MS, tick)

    def close_window() -> None:
        nonlocal closing
        if closing:
            return
        closing = True
        controller.close()
        refresh()
        # The worker may have already exited after an error or its command limit.
        # If it has, no new CLOSED notice will arrive.
        if finished:
            root.destroy()
        else:
            status.set("Closing the local worker…")

    root.protocol("WM_DELETE_WINDOW", close_window)
    refresh()
    controller.start()
    root.after(SCAN_MS, tick)
    try:
        root.mainloop()
    finally:
        controller.close()
        controller.join(STARTUP_TIMEOUT + COMMAND_TIMEOUT + QUIT_TIMEOUT + 2)


if __name__ == "__main__":
    import argparse

    argparse.ArgumentParser(description=__doc__).parse_args()
    launch()
