"""Test child only: real withdrawn Tk consuming typed NFV1, no SVG or product worker."""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import struct
import sys
import unittest

HEADER = struct.Struct(">4sQQH")
LEAF = struct.Struct(">BHHHHHH")
EVENT = struct.Struct(">4sQQHH")
MAX_FRAME = 1024
MAX_LEAVES = 17


class ProbeError(ValueError):
    pass


def require(ok, message):
    if not ok:
        raise ProbeError(message)


@dataclass(frozen=True)
class Leaf:
    kind: int
    action: int
    x: int
    y: int
    w: int
    h: int
    caption: str

    @property
    def rect(self):
        return self.x, self.y, self.w, self.h


@dataclass(frozen=True)
class Frame:
    owner: int
    generation: int
    leaves: tuple[Leaf, ...]

    def event(self, index, fuel):
        require(0 <= index < len(self.leaves) and 1 <= fuel <= 4096, "invalid leaf or fuel")
        item = self.leaves[index]
        require(item.kind == 2 and 1 <= item.action <= MAX_LEAVES, "leaf cannot route a test action")
        return EVENT.pack(b"NEV1", self.owner, self.generation, item.action, fuel)


def overlaps(a, b):
    return (a.x < b.x + b.w and b.x < a.x + a.w
            and a.y < b.y + b.h and b.y < a.y + a.h)


def decode(packet):
    require(type(packet) is bytes and HEADER.size <= len(packet) <= MAX_FRAME, "bad typed frame length")
    tag, owner, generation, count = HEADER.unpack_from(packet)
    require(tag == b"NFV1" and owner and generation and 1 <= count <= MAX_LEAVES, "bad typed frame header")
    pos, next_slot, text_bytes = HEADER.size, 1, 0
    leaves = []
    for _ in range(count):
        require(pos + LEAF.size <= len(packet), "truncated typed leaf")
        kind, action, x, y, w, h, size = LEAF.unpack_from(packet, pos)
        pos += LEAF.size
        require(kind in (1, 2) and (not action or kind == 2 and action == next_slot)
                and 0 < w <= 360 and x + w <= 360 and 0 < h <= 640 and y + h <= 640
                and 1 <= size <= len(packet) - pos, "invalid leaf geometry, kind, route, or length")
        try:
            text = packet[pos:pos + size].decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            raise ProbeError("invalid typed caption") from None
        pos += size
        text_bytes += size
        require(text_bytes <= 4096 and len(text.encode("utf-16-le")) // 2 <= 36
                and all(0x20 <= ord(c) <= 0xD7FF or 0xE000 <= ord(c) <= 0xFFFD
                        or 0x10000 <= ord(c) <= 0x10FFFF for c in text),
                "typed caption is outside profile")
        leaf = Leaf(kind, action, x, y, w, h, text)
        require(not any(overlaps(leaf, prior) for prior in leaves), "overlapping typed leaves")
        leaves.append(leaf)
        if action:
            next_slot += 1
    require(pos == len(packet), "trailing bytes")
    return Frame(owner, generation, tuple(leaves))


def read_exact(stream, n):
    data = bytearray()
    while len(data) < n:
        part = stream.read(n - len(data))
        require(bool(part), "test bridge ended early")
        data.extend(part)
    return bytes(data)


class Bridge:
    def __init__(self):
        self.source = sys.stdin.buffer
        self.sink = sys.stdout.buffer
        self.sent = 0

    def reply(self):
        tag = read_exact(self.source, 1)
        if tag == b"R":
            reason = read_exact(self.source, 1)
            require(reason in (b"S", b"F"), "unrecognized controlled refusal")
            return ("stale" if reason == b"S" else "fuel"), None
        require(tag == b"F", "unknown test response")
        size = struct.unpack(">I", read_exact(self.source, 4))[0]
        require(HEADER.size <= size <= MAX_FRAME, "invalid private frame envelope")
        return "frame", decode(read_exact(self.source, size))

    def click(self, packet):
        require(len(packet) == EVENT.size and self.sent < 6, "test action budget exceeded")
        self.sink.write(b"C" + packet)
        self.sink.flush()
        self.sent += 1
        return self.reply()

    def finish(self):
        require(self.sent == 6, "unfinished Tk scenarios")
        self.sink.write(b"X")
        self.sink.flush()


class WithdrawnPresenter:
    def __init__(self, root, bridge, ttk):
        self.root, self.bridge, self.ttk = root, bridge, ttk
        self.current = None
        self.canvas = None
        self.widgets = []
        self.callbacks = {}
        self.fuel = 128
        self.result = None

    def _callback(self, frame, position):
        def invoke():
            if self.current is not frame:
                self.result = "local-stale"
                return
            outcome, response = self.bridge.click(frame.event(position, self.fuel))
            self.result = outcome
            if response is not None:
                require(response.owner == frame.owner and response.generation == frame.generation + 1,
                        "test response is not in the current scene sequence")
                self.present(response)
        return invoke

    def present(self, frame):
        # Stage only native Label/Button instances at independent typed bounds.
        # No raw SVG is received or parsed, and no product UI module is invoked.
        stage = self.ttk.Frame(self.root, width=360, height=640)
        stage.pack_propagate(False)
        widgets, callbacks = [], {}
        try:
            for pos, leaf in enumerate(frame.leaves):
                if leaf.action:
                    callback = self._callback(frame, pos)
                    widget = self.ttk.Button(stage, text=leaf.caption, command=callback)
                    callbacks[pos] = callback
                else:
                    widget = self.ttk.Label(stage, text=leaf.caption, takefocus=False)
                widget.place(x=leaf.x, y=leaf.y, width=leaf.w, height=leaf.h)
                widgets.append(widget)
            stage.pack(anchor="nw")
        except Exception:
            stage.destroy()
            raise
        retired = self.canvas
        self.current, self.canvas, self.widgets, self.callbacks = frame, stage, widgets, callbacks
        if retired is not None:
            retired.destroy()
        self.root.update_idletasks()
        require(not self.root.winfo_viewable() and not stage.winfo_viewable(), "Tk test became visible")

    def check_actual_widgets(self):
        for widget, leaf in zip(self.widgets, self.current.leaves, strict=True):
            require(isinstance(widget, self.ttk.Button if leaf.action else self.ttk.Label),
                    "unexpected real Tk widget kind")
            place = widget.place_info()
            require(tuple(int(place[k]) for k in ("x", "y", "width", "height")) == leaf.rect
                    and str(widget.cget("text")) == leaf.caption, "real Tk materialization differs")

    def invoke(self, pos, expected):
        self.result = None
        self.widgets[pos].invoke()
        require(self.result == expected, "real Tk callback gave an unexpected reply")
        self.check_actual_widgets()


def window_smoke():
    import tkinter as tk
    from tkinter import ttk

    pipe = Bridge()
    initial_kind, initial = pipe.reply()
    require(initial_kind == "frame", "test bridge did not send a valid real initial frame")
    require([l.caption for l in initial.leaves] ==
            ["Daymark", "Early", "Late", "No time picked", "Clear choice"], "initial model differs")
    root = tk.Tk()
    root.withdraw()
    faults = []
    root.report_callback_exception = lambda *_: faults.append("controlled Tk callback failure")
    try:
        host = WithdrawnPresenter(root, pipe, ttk)
        host.present(initial)
        host.check_actual_widgets()
        require(set(host.callbacks) == {1, 2, 4}, "expected three genuinely routeable buttons")
        a, b = host.widgets[1], host.widgets[2]
        require(a is not b and a.winfo_parent() == b.winfo_parent() == str(host.canvas)
                and initial.leaves[1].y == initial.leaves[2].y
                and initial.leaves[1].x + initial.leaves[1].w < initial.leaves[2].x,
                "Early/Late are not distinct side-by-side real controls")

        def result_caption():
            return str(host.widgets[3].cget("text"))

        retired_widget, retired_callback = host.widgets[1], host.callbacks[1]
        previous_packet = initial.event(1, 128)
        asked = [result_caption()]
        host.invoke(1, "frame")
        asked.append(result_caption())
        require(not retired_widget.winfo_exists(), "old Tk action widget was left live")
        prior_sent, current, current_widgets = pipe.sent, host.current, tuple(host.widgets)
        retired_callback()
        require(host.result == "local-stale" and pipe.sent == prior_sent and host.current is current,
                "retired Tk callback emitted a new request")
        rejection, other = pipe.click(previous_packet)
        require(rejection == "stale" and other is None and host.current is current,
                "same-owner stale packet was not refused by the actual Rust boundary")

        host.fuel = 8
        host.invoke(2, "fuel")
        require(host.current is current and tuple(host.widgets) == current_widgets
                and result_caption() == "Early slot picked", "failed guest click changed live widgets")
        host.fuel = 128
        host.invoke(2, "frame")
        asked.append(result_caption())
        host.invoke(4, "frame")
        asked.append(result_caption())
        host.invoke(1, "frame")
        asked.append(result_caption())
        require(asked == ["No time picked", "Early slot picked", "Late slot picked",
                          "No time picked", "Early slot picked"], "actual widget results differ")
        require(not root.winfo_viewable() and not faults, "visible desktop or failed Tk callback")
        report = {"outcome": "passed-withdrawn-tk", "tk": str(root.getvar("tk_patchLevel")),
                  "callbacks_from_real_tk_widgets": 5, "accepted_actual_guest_callbacks": 4,
                  "status_captions": asked, "button_bounds": [initial.leaves[i].rect for i in (1, 2, 4)],
                  "local_stale_sent_nothing": True, "rust_stale_packet_refused": True,
                  "late_fuel_rollback_kept_widgets": True, "six_bounded_requests": pipe.sent == 6,
                  "svg_input": False, "visible_desktop": False}
    finally:
        root.destroy()
    return pipe, report


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--report", type=Path, required=True)
    a = p.parse_args()
    try:
        pipe, report = window_smoke()
        with a.report.open("x", encoding="utf-8") as f:
            json.dump(report, f, indent=2)
            f.write("\n")
        pipe.finish()
    except Exception as error:
        # Never print raw protocol frames, owned paths, action data or Tcl text.
        print("controlled Tk bridge failed: " + type(error).__name__, file=sys.stderr)
        raise SystemExit(1)


class PureCodecTests(unittest.TestCase):
    def test_independent_versioned_golden_agrees_with_rust(self):
        packet = (HEADER.pack(b"NFV1", 1, 2, 2)
                  + LEAF.pack(1, 0, 20, 24, 21, 26, 1) + b"A"
                  + LEAF.pack(2, 1, 20, 60, 30, 26, 3) + b"B<&")
        frame = decode(packet)
        self.assertEqual(frame.leaves[1].caption, "B<&")
        self.assertEqual(frame.leaves[1].rect, (20, 60, 30, 26))
        self.assertRaises(ProbeError, frame.event, 0, 128)
        self.assertEqual(frame.event(1, 128),
                         b"NEV1\0\0\0\0\0\0\0\1\0\0\0\0\0\0\0\2\0\1\0\x80")
        for candidate in (packet[:-1], packet + b"\0", b"NFV2" + packet[4:],
                          packet[:42] + b"\x18" + packet[43:], packet[:24] + b"\1" + packet[25:]):
            self.assertRaises(ProbeError, decode, candidate)


if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test"]:
        unittest.main(argv=[sys.argv[0], "-v"])
    else:
        main()
