"""Local, bounded client for the portable-input worker. No networking or Android OS."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
from pathlib import Path
import queue
import re
import subprocess
import threading
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
EXE = ROOT / "target" / "release" / "a64_runtime.exe"
APK = ROOT / "fixtures" / "portable_button" / "portable-button-taps-v2.apk"
PIN = "d8976156ac6bda4f1ba59e9fd341e4499b9e1e33db9489583ac3f63ac70e2031"
MAX_SVG = 32768
SVG = "{http://www.w3.org/2000/svg}"
HEADER = re.compile(rb"FRAME (boot|click|state) ([0-9a-f]{72}) (0|[1-9][0-9]{0,3}) ([1-9][0-9]{0,4})\n")
REJECT = re.compile(rb"REJECT (protocol|handle|fuel|listener|runtime)\n")


class ProtocolError(RuntimeError):
    pass


class Rejected(ProtocolError):
    """A recoverable command refusal; the known committed frame is unchanged."""


@dataclass(frozen=True)
class Frame:
    kind: str
    token: bytes
    steps: int
    label: str


def read_frame(reader, expected: str) -> Frame:
    header = reader.readline(129)
    if not header:
        raise ProtocolError("Runtime đã đóng trước khi gửi khung; kiểm tra bản release có chế độ APK tương tác.")
    rejected = REJECT.fullmatch(header)
    if rejected:
        raise Rejected(rejected[1].decode("ascii"))
    match = HEADER.fullmatch(header)
    if not match or match[1].decode("ascii") != expected:
        raise ProtocolError("Khung phản hồi không đúng lệnh.")
    steps, n = int(match[3]), int(match[4])
    if steps > 4096 or (expected == "state") != (steps == 0) or n > MAX_SVG:
        raise ProtocolError("Số lệnh hoặc độ dài khung không hợp lệ.")
    raw = reader.read(n)  # buffered pipe, length is bytes, not Unicode characters
    if len(raw) != n or not raw.endswith(b"\n") or b"<!" in raw or b"<?" in raw:
        raise ProtocolError("SVG bị cắt hoặc có khai báo không hỗ trợ.")
    try:
        root = ET.fromstring(raw.decode("utf-8", errors="strict"))
    except (UnicodeDecodeError, ET.ParseError) as e:
        raise ProtocolError("SVG không phải XML UTF-8 hợp lệ.") from e
    children = list(root)
    if root.tag != SVG + "svg" or [e.tag for e in children] != [SVG+"rect"] * 3 + [SVG+"g"]:
        raise ProtocolError("Bố cục SVG không thuộc khung của runtime.")
    rows = list(children[-1])
    if (not 2 <= len(rows) <= 20
            or any(row.tag != SVG+"text" or len(row) != 0 for row in rows)
            or rows[0].text != "Portable Activity"):
        raise ProtocolError("Thiếu vùng chữ của Activity.")
    values = [row.text or "" for row in rows[1:]]
    if any(len(row) > 36 for row in values):
        raise ProtocolError("Vượt giới hạn dòng hiển thị.")
    # Only inert text reaches Tk; never execute/render untrusted SVG markup.
    return Frame(expected, match[2], steps, "\n".join(values))


class Pipe:
    """Used exclusively by the controller thread. Timeout terminates this child only."""

    def __init__(self, process, timeout: float = 5.0):
        self.process = process
        self.timeout = timeout
        self.token = None

    @classmethod
    def launch(cls):
        with APK.open("rb") as stream:
            data = stream.read(2 * 1024 * 1024 + 1)
        if len(data) > 2 * 1024 * 1024 or hashlib.sha256(data).hexdigest() != PIN:
            raise ProtocolError("APK tương tác không khớp bản mẫu đã ký.")
        return cls(subprocess.Popen(
            [str(EXE), "apk-portable-input-verified", str(APK), PIN],
            cwd=ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        ))

    def _timed(self, fn, timeout=None):
        # A watchdog is needed even inside a worker thread: a missing newline
        # or unread body otherwise holds the process and prevents clean close.
        finished = threading.Event()
        gate = threading.Lock()
        timed_out = threading.Event()

        def expire():
            with gate:
                if not finished.is_set():
                    timed_out.set()
                    if self.process.poll() is None:
                        try:
                            self.process.kill()
                        except OSError:
                            pass

        timer = threading.Timer(self.timeout if timeout is None else timeout, expire)
        timer.daemon = True
        timer.start()
        try:
            try:
                result = fn()
            finally:
                with gate:
                    finished.set()
                timer.cancel()
                timer.join()
        except (OSError, ProtocolError) as exc:
            if timed_out.is_set():
                raise ProtocolError("Runtime hết thời gian phản hồi.") from exc
            raise
        if timed_out.is_set():
            raise ProtocolError("Runtime hết thời gian phản hồi.")
        return result

    def _send(self, line: bytes):
        self.process.stdin.write(line)
        self.process.stdin.flush()

    def boot(self):
        frame = self._timed(lambda: read_frame(self.process.stdout, "boot"))
        self.token = frame.token
        return frame

    def click(self):
        if self.token is None:
            raise ProtocolError("Chưa có Button đang hoạt động.")

        def action():
            self._send(b"CLICK " + self.token + b" 1024\n")
            return read_frame(self.process.stdout, "click")
        frame = self._timed(action)
        self.token = frame.token
        return frame

    def close(self, graceful=True):
        try:
            if graceful and self.token is not None:
                def finish():
                    self._send(b"CLOSE\n")
                    if self.process.stdout.readline(129) != b"CLOSED\n":
                        raise ProtocolError("Runtime chưa xác nhận đã đóng.")
                self._timed(finish, min(self.timeout, 1.5))
                if self.process.wait(timeout=1.5) != 0:
                    raise ProtocolError("Runtime đóng không thành công.")
        finally:
            try:
                if self.process.poll() is None:
                    self.process.kill()
                self.process.wait(timeout=2.0)
            finally:
                self.process.stdin.close()
                self.process.stdout.close()
                self.token = None


@dataclass(frozen=True)
class Notice:
    kind: str
    frame: Frame | None = None
    detail: str = ""
    child_pid: int | None = None


class Controller:
    """Single owner of one child. All subprocess I/O happens off the Tk thread."""
    def __init__(self):
        self.commands = queue.Queue(maxsize=1)
        self.notices = queue.Queue(maxsize=12)
        self.stopping = threading.Event()
        self.thread = threading.Thread(target=self._run, name="portable APK input")
        self.exit_code = None

    def start(self):
        self.thread.start()

    def click(self):
        if self.stopping.is_set():
            return False
        try:
            self.commands.put_nowait("click")
            return True
        except queue.Full:
            return False

    def close(self):
        self.stopping.set()

    def _run(self):
        pipe, healthy = None, False
        try:
            if self.stopping.is_set():
                return
            pipe = Pipe.launch()
            boot = pipe.boot()
            healthy = True
            self.notices.put_nowait(Notice("frame", boot, child_pid=pipe.process.pid))
            while not self.stopping.is_set():
                if pipe.process.poll() is not None:
                    raise ProtocolError("Runtime đã thoát ngoài dự kiến.")
                try:
                    self.commands.get(timeout=0.05)
                except queue.Empty:
                    continue
                if self.stopping.is_set():
                    break
                try:
                    self.notices.put_nowait(Notice("frame", pipe.click(), child_pid=pipe.process.pid))
                except Rejected as e:
                    self.notices.put_nowait(Notice("reject", detail=str(e)))
        except (OSError, ProtocolError, ValueError) as e:
            healthy = False
            self.notices.put_nowait(Notice("error", detail=str(e)))
        finally:
            try:
                if pipe is not None:
                    pipe.close(healthy)
            except (OSError, ProtocolError, subprocess.TimeoutExpired) as e:
                self.notices.put_nowait(Notice("error", detail=str(e)))
            finally:
                self.stopping.set()
                self.exit_code = pipe.process.poll() if pipe else None
                self.notices.put_nowait(Notice("closed", child_pid=pipe.process.pid if pipe else None))
