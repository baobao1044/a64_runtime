"""Local, bounded client for the portable-input worker. No networking or Android OS."""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from io import StringIO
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
SETTINGS_PIN = "0aaed041ef79486c8eb000faa1540dcb685ac2dc7012af878cbc4190ec415dd9"
SETTINGS_SIZE = 10359
MAX_SVG = 32768
MAX_LINES = 19
MAX_LINE_CHARS = 36
MAX_TEXT_BYTES = 4096
SVG = "{http://www.w3.org/2000/svg}"
HEADER = re.compile(rb"FRAME (boot|click|state|back) ([0-9a-f]{72}) (0|[1-9][0-9]{0,3}) ([1-9][0-9]{0,4})\n")
ACTION = re.compile(r"[0-9a-f]{72}")
REJECT = re.compile(rb"REJECT (protocol|handle|fuel|listener|runtime)\n")


class ProtocolError(RuntimeError):
    pass


class Rejected(ProtocolError):
    """A recoverable command refusal; the known committed frame is unchanged."""


@dataclass(frozen=True)
class Row:
    text: str
    button: bool
    action: bytes | None = field(default=None, repr=False)


@dataclass(frozen=True)
class Frame:
    kind: str
    token: bytes = field(repr=False)
    steps: int
    label: str
    rows: tuple[Row, ...] = ()
    can_back: bool = False


ROOT_ATTRS = {
    "width": "360", "height": "640", "viewBox": "0 0 360 640",
    "{http://www.w3.org/XML/1998/namespace}space": "preserve",
}
BACKGROUND = (
    {"width": "360", "height": "640", "rx": "28", "fill": "#172431"},
    {"x": "10", "y": "10", "width": "340", "height": "620", "rx": "20", "fill": "#fafbfe"},
    {"x": "156", "y": "18", "width": "48", "height": "5", "rx": "2.5", "fill": "#596674"},
)
GROUP_ATTRS = {"font-family": "monospace", "fill": "#172431"}
TITLE_ATTRS = {"x": "26", "y": "66", "font-size": "15", "font-weight": "bold"}


def _invalid_shape():
    raise ProtocolError("Bố cục SVG không thuộc khung của runtime.")


def _spacing(value):
    return not value or not value.strip(" \t\r\n")


def _shape(node, tag, attrs, *, leaf=False):
    if node.tag != SVG + tag or node.attrib != attrs or not _spacing(node.tail):
        _invalid_shape()
    if leaf and len(node):
        _invalid_shape()
    if tag != "text" and not _spacing(node.text):
        _invalid_shape()


def _parse_svg(raw: bytes, marker: bytes):
    try:
        # Decode separately to rule out XML auto-detecting a non-UTF-8 input.
        text = raw.decode("utf-8", errors="strict")
        # ElementTree strips declarations from attributes; check those too.
        events = ET.iterparse(StringIO(text), events=("start-ns",))
        namespaces = [entry for _, entry in events]
        root = events.root
    except (UnicodeDecodeError, ET.ParseError, ValueError):
        raise ProtocolError("SVG không phải XML UTF-8 hợp lệ.") from None
    if namespaces != [("", SVG[1:-1])] or len(root) != 4:
        _invalid_shape()
    group = root[3]
    if len(group) < 2:
        _invalid_shape()
    entries = list(group)[1:]
    structured = entries[0].tag == SVG + "g"
    # Retain old attrless leaf framing compatibility, without accepting unknown
    # attributes in either the compact legacy form or real renderer form.
    compact = not structured and not root.attrib
    _shape(root, "svg", {} if compact else ROOT_ATTRS)
    for node, attrs in zip(list(root)[:3], BACKGROUND):
        _shape(node, "rect", {} if compact else attrs, leaf=True)
    _shape(group, "g", {} if compact else GROUP_ATTRS)
    _shape(group[0], "text", {} if compact else TITLE_ATTRS, leaf=True)
    if group[0].text != "Portable Activity" or len(entries) > MAX_LINES:
        _invalid_shape()

    line_count = byte_count = 0

    def text_line(node):
        nonlocal line_count, byte_count
        y = 104 + 26 * line_count
        _shape(node, "text", {} if compact else {"x": "26", "y": str(y), "font-size": "14"}, leaf=True)
        text = node.text or ""
        line_count += 1
        byte_count += len(text.encode("utf-8"))
        if (line_count > MAX_LINES or byte_count > MAX_TEXT_BYTES
                or len(text) > MAX_LINE_CHARS or "\n" in text or "\r" in text):
            raise ProtocolError("Vượt giới hạn dòng hiển thị.")
        return text

    if not structured:
        return "\n".join(map(text_line, entries)), ()

    rows = []
    distinct = {marker}
    for entry in entries:
        kind = entry.get("data-kind")
        if kind not in ("label", "button") or not len(entry):
            _invalid_shape()
        button = kind == "button"
        action = entry.get("data-action")
        attrs = {"data-kind": kind}
        action_bytes = None
        if action is not None:
            if not button or not ACTION.fullmatch(action):
                _invalid_shape()
            action_bytes = action.encode("ascii")
            if action_bytes in distinct:
                _invalid_shape()
            distinct.add(action_bytes)
            attrs["data-action"] = action
        _shape(entry, "g", attrs)
        children = iter(entry)
        lines = []
        for node in children:
            if button:
                y = 104 + 26 * line_count
                _shape(node, "rect", {
                    "x": "20", "y": str(y - 17), "width": "320", "height": "24",
                    "rx": "5", "fill": "#e1e8f0",
                }, leaf=True)
                node = next(children, None)
                if node is None:
                    _invalid_shape()
            lines.append(text_line(node))
        rows.append(Row("\n".join(lines), button, action_bytes))
    return "\n".join(row.text for row in rows), tuple(rows)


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
    if steps > 4096 or (expected in ("state", "back")) != (steps == 0) or n > MAX_SVG:
        raise ProtocolError("Số lệnh hoặc độ dài khung không hợp lệ.")
    raw = reader.read(n)  # buffered pipe, length is bytes, not Unicode characters
    if len(raw) != n or not raw.endswith(b"\n") or b"<!" in raw or b"<?" in raw or b"\x00" in raw:
        raise ProtocolError("SVG bị cắt hoặc có khai báo không hỗ trợ.")
    label, rows = _parse_svg(raw, match[2])
    # Only inert text reaches Tk; never interpret the SVG as active content.
    return Frame(expected, match[2], steps, label, rows)


class Pipe:
    """Used exclusively by the controller thread. Timeout terminates this child only."""

    def __init__(self, process, timeout: float = 5.0):
        self.process = process
        self.timeout = timeout
        self.frame = None
        self._suspended_routes = frozenset()

    @staticmethod
    def _routes(frame):
        return frozenset([frame.token, *(row.action for row in frame.rows if row.action is not None)])

    @property
    def token(self):
        return self.frame.token if self.frame is not None else None

    @classmethod
    def launch(cls, settings_apk=None, *, exe=EXE):
        apk = APK if settings_apk is None else Path(settings_apk).resolve()
        pin = PIN if settings_apk is None else SETTINGS_PIN
        limit = 2 * 1024 * 1024 if settings_apk is None else SETTINGS_SIZE
        with apk.open("rb") as stream:
            data = stream.read(limit + 1)
        if (len(data) > limit or (settings_apk is not None and len(data) != limit)
                or hashlib.sha256(data).hexdigest() != pin):
            raise ProtocolError("APK tương tác không khớp bản mẫu đã ký.")
        return cls(subprocess.Popen(
            [str(Path(exe).resolve()), "apk-portable-input-verified", str(apk), pin],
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
        except (OSError, ProtocolError):
            if timed_out.is_set():
                raise ProtocolError("Runtime hết thời gian phản hồi.") from None
            raise
        if timed_out.is_set():
            raise ProtocolError("Runtime hết thời gian phản hồi.")
        return result

    def _send(self, line: bytes):
        self.process.stdin.write(line)
        self.process.stdin.flush()

    def boot(self):
        frame = self._timed(lambda: read_frame(self.process.stdout, "boot"))
        self.frame = frame
        self._suspended_routes = frozenset()
        return frame

    def click(self, frame=None, row=None):
        current = self.frame
        if current is None:
            raise Rejected("handle")
        if frame is None and row is None and not current.rows:
            action_token = current.token
        else:
            if frame is not current or type(row) is not int or not 0 <= row < len(current.rows):
                raise Rejected("handle")
            selected = current.rows[row]
            if not selected.button or selected.action is None:
                raise Rejected("handle")
            action_token = selected.action

        def action():
            self._send(b"CLICK " + action_token + b" 1024\n")
            return read_frame(self.process.stdout, "click")
        next_frame = self._timed(action)
        if (any(item.action is not None for item in current.rows)
                and next_frame.rows and all(not item.button for item in next_frame.rows)):
            suspended = self._routes(current)
            if next_frame.token in suspended:
                raise ProtocolError("Runtime tái sử dụng định danh của khung đã tạm dừng.")
            next_frame = replace(next_frame, can_back=True)
            self._suspended_routes = suspended
        self.frame = next_frame
        return next_frame

    def back(self, frame):
        if frame is None or frame is not self.frame or not frame.can_back:
            raise Rejected("handle")

        def action():
            self._send(b"BACK " + frame.token + b"\n")
            return read_frame(self.process.stdout, "back")
        next_frame = self._timed(action)
        retired = self._suspended_routes | self._routes(frame)
        if (not any(row.action is not None for row in next_frame.rows)
                or not self._routes(next_frame).isdisjoint(retired)):
            raise ProtocolError("Runtime không làm mới khung hành động sau lệnh Back.")
        self._suspended_routes = frozenset()
        self.frame = next_frame
        return next_frame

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
                self.frame = None
                self._suspended_routes = frozenset()


@dataclass(frozen=True)
class Notice:
    kind: str
    frame: Frame | None = None
    detail: str = ""
    child_pid: int | None = None


@dataclass(frozen=True)
class ClickRequest:
    frame: Frame | None
    row: int | None


@dataclass(frozen=True)
class BackRequest:
    frame: Frame


class Controller:
    """Single owner of one child. All subprocess I/O happens off the Tk thread."""
    def __init__(self, settings_apk=None):
        self.settings_apk = settings_apk
        self.commands = queue.Queue(maxsize=1)
        self.notices = queue.Queue(maxsize=12)
        self.stopping = threading.Event()
        self.thread = threading.Thread(target=self._run, name="portable APK input")
        self.exit_code = None

    def start(self):
        self.thread.start()

    def click(self, frame=None, row=None):
        return self._enqueue(ClickRequest(frame, row))

    def back(self, frame):
        return self._enqueue(BackRequest(frame))

    def _enqueue(self, command):
        if self.stopping.is_set():
            return False
        try:
            self.commands.put_nowait(command)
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
            pipe = Pipe.launch() if self.settings_apk is None else Pipe.launch(self.settings_apk)
            boot = pipe.boot()
            healthy = True
            self.notices.put_nowait(Notice("frame", boot, child_pid=pipe.process.pid))
            while not self.stopping.is_set():
                if pipe.process.poll() is not None:
                    raise ProtocolError("Runtime đã thoát ngoài dự kiến.")
                try:
                    command = self.commands.get(timeout=0.05)
                except queue.Empty:
                    continue
                if self.stopping.is_set():
                    break
                try:
                    if isinstance(command, BackRequest):
                        frame = pipe.back(command.frame)
                    else:
                        frame = pipe.click(command.frame, command.row)
                    self.notices.put_nowait(Notice("frame", frame, child_pid=pipe.process.pid))
                except Rejected as e:
                    self.notices.put_nowait(Notice("reject", detail=ACTION.sub("[ẩn]", str(e))))
        except (OSError, ProtocolError, ValueError) as e:
            healthy = False
            self.notices.put_nowait(Notice("error", detail=ACTION.sub("[ẩn]", str(e))))
        finally:
            try:
                if pipe is not None:
                    pipe.close(healthy)
            except (OSError, ProtocolError, subprocess.TimeoutExpired) as e:
                self.notices.put_nowait(Notice("error", detail=ACTION.sub("[ẩn]", str(e))))
            finally:
                self.stopping.set()
                self.exit_code = pipe.process.poll() if pipe else None
                self.notices.put_nowait(Notice("closed", child_pid=pipe.process.pid if pipe else None))
