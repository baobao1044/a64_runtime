"""Optional read-only Windows viewer for the project log (no subprocesses)."""
from __future__ import annotations

import codecs
import io
import os
from dataclasses import dataclass
from pathlib import Path

LOG_PATH = Path(r"D:\New Project\log-lam-viec.txt")
MAX_READ = 64 * 1024
MAX_LINES = 1000
MAX_CHARS = 256 * 1024
POLL_MS = 500
CHECK_BYTES = 128


@dataclass(frozen=True)
class Update:
    text: str = ""
    reset: bool = False
    waiting: bool = False
    pending: bool = False


class LogTail:
    """Poll a UTF-8 file without retaining a handle or modifying the source."""

    def __init__(self, path=LOG_PATH):
        self.path = Path(path)
        self._identity = None
        self._offset = 0
        self._head = b""
        self._seam = b""
        self._decoder = self._new_decoder()

    @staticmethod
    def _new_decoder(at_file_start=True):
        encoding = "utf-8-sig" if at_file_start else "utf-8"
        decoder = codecs.getincrementaldecoder(encoding)(errors="replace")
        return io.IncrementalNewlineDecoder(decoder, translate=True)

    def poll(self):
        remaining = MAX_READ
        try:
            stream = self.path.open("rb", buffering=0)
        except FileNotFoundError:
            self._identity = None
            return Update(waiting=True)
        with stream:
            def read_at(position, count):
                nonlocal remaining
                count = min(count, remaining)
                stream.seek(position)
                result = stream.read(count)
                remaining -= count
                return result

            stat = os.fstat(stream.fileno())
            identity = (stat.st_dev, stat.st_ino)
            size = stat.st_size
            reset = identity != self._identity or size < self._offset
            if not reset and size:
                # Also catch ordinary truncate-and-regrow between ticks on the
                # same file ID (e.g., an editor that saves in place).
                reset = (
                    read_at(0, len(self._head)) != self._head
                    or read_at(self._offset - len(self._seam), len(self._seam)) != self._seam
                )
            if reset:
                if size <= MAX_READ:
                    # Keep the beginning of a fitting file. If verification spent some
                    # of this tick's budget, the normal pending poll reads the rest.
                    start = 0
                    boundary = b"\n"
                    raw = read_at(0, size)
                    head = raw[:CHECK_BYTES]
                else:
                    head = read_at(0, min(size, CHECK_BYTES))
                    start = max(0, size - remaining + (size > remaining))
                    boundary = read_at(start - 1, 1) if start else b"\n"
                    raw = read_at(start, min(size - start, remaining))
                visible = raw
                if start and boundary == b"\r" and raw.startswith(b"\n"):
                    # The bounded reset window starts inside one CRLF separator.
                    visible = raw[1:]
                elif start and boundary not in (b"\n", b"\r"):
                    cr, lf = raw.find(b"\r"), raw.find(b"\n")
                    # Match the universal-newline decoder: a CR with a following
                    # byte is a separator, paired with LF when present.
                    if 0 <= cr < len(raw) - 1 and (lf < 0 or cr < lf):
                        end = cr + (2 if raw[cr + 1:cr + 2] == b"\n" else 1)
                        visible = raw[end:]
                    elif lf >= 0:
                        visible = raw[lf + 1:]
                    else:
                        # With no confirmed separator (including an unresolved
                        # final CR), show the giant line's UTF-8-safe suffix.
                        visible = raw.lstrip(bytes(range(0x80, 0xC0)))
                # Only a BOM at physical byte zero is a file signature.
                self._decoder = self._new_decoder(at_file_start=(start == 0))
                self._head = head
                self._seam = raw[-CHECK_BYTES:]
                self._offset = start + len(raw)
            else:
                raw = read_at(self._offset, max(0, size - self._offset))
                visible = raw
                self._head = (self._head + raw)[:CHECK_BYTES]
                self._seam = (self._seam + raw)[-CHECK_BYTES:]
                self._offset += len(raw)
            self._identity = identity
            return Update(self._decoder.decode(visible), reset, pending=self._offset < size)


def launch():
    import tkinter as tk
    from tkinter import ttk

    root = tk.Tk()
    root.title("Nhật ký dự án | Chỉ đọc")
    root.geometry("930x570")
    frame = ttk.Frame(root, padding=12)
    frame.pack(fill="both", expand=True)
    ttk.Label(frame, text=str(LOG_PATH)).pack(anchor="w", pady=(0, 6))
    body = ttk.Frame(frame)
    body.pack(fill="both", expand=True)
    display = tk.Text(body, wrap="word", state="disabled", font=("Consolas", 10))
    scroll = ttk.Scrollbar(body, orient="vertical", command=display.yview)
    display.configure(yscrollcommand=scroll.set)
    scroll.pack(side="right", fill="y")
    display.pack(fill="both", expand=True)
    status = tk.StringVar(value="Đang đọc…")
    ttk.Label(frame, textvariable=status).pack(anchor="w", pady=(6, 0))

    tail = LogTail()
    timer = None

    def tick():
        nonlocal timer
        try:
            update = tail.poll()
        except OSError as exc:
            status.set(f"Chưa đọc được tệp; sẽ thử lại: {exc.strerror or exc}")
        else:
            if update.reset or update.text:
                follow = update.reset or display.yview()[1] >= 0.999
                display.configure(state="normal")
                if update.reset:
                    display.delete("1.0", "end")
                display.insert("end", update.text)
                line, column = map(int, display.index("end-1c").split("."))
                excess_lines = line - int(column == 0) - MAX_LINES
                if excess_lines > 0:
                    display.delete("1.0", f"{excess_lines + 1}.0")
                count = display.count("1.0", "end-1c", "chars")
                if count and count[0] > MAX_CHARS:
                    display.delete("1.0", f"end-1c-{MAX_CHARS}c")
                display.configure(state="disabled")
                if follow:
                    display.see("end")
            if update.waiting:
                status.set("Đang chờ tệp xuất hiện. Phần đang thấy (nếu có) là nội dung cũ.")
            else:
                status.set("Chỉ đọc · " + ("Đang đọc các dòng mới…" if update.pending else "Theo dõi mỗi 0,5 giây · Tối đa 1.000 dòng gần nhất"))
        timer = root.after(POLL_MS, tick)

    def close():
        if timer is not None:
            root.after_cancel(timer)
        root.destroy()

    root.protocol("WM_DELETE_WINDOW", close)
    tick()
    root.mainloop()


if __name__ == "__main__":
    launch()
