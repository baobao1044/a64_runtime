"""Offline, no APK or GUI: byte framing, refusal, and timeout/reaping checks."""
from dataclasses import replace
from html import escape
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import subprocess
import sys
import time
import unittest

import portable_input as adapter
from portable_input import Controller, Frame, MAX_SVG, Pipe, ProtocolError, Rejected, Row, read_frame


def svg(label="Chào ☀ &lt;tap&gt;&amp;", extra=""):
    return ('<svg xmlns="http://www.w3.org/2000/svg"><rect/><rect/><rect/>'
            '<g><text>Portable Activity</text><text>' + label + '</text>' + extra + '</g></svg>\n').encode()


def wire(body, kind=b"boot", steps=b"13", token=b"a" * 72, length=None):
    return (b"FRAME " + kind + b" " + token + b" " + steps + b" "
            + str(len(body) if length is None else length).encode() + b"\n" + body)


def grouped(rows):
    parts = [
        '<svg xmlns="http://www.w3.org/2000/svg" width="360" height="640" viewBox="0 0 360 640" xml:space="preserve">',
        '<rect width="360" height="640" rx="28" fill="#172431"/>',
        '<rect x="10" y="10" width="340" height="620" rx="20" fill="#fafbfe"/>',
        '<rect x="156" y="18" width="48" height="5" rx="2.5" fill="#596674"/>',
        '<g font-family="monospace" fill="#172431">',
        '<text x="26" y="66" font-size="15" font-weight="bold">Portable Activity</text>',
    ]
    y = 104
    for button, action, text in rows:
        mark = "" if action is None else f' data-action="{action}"'
        parts.append(f'<g data-kind="{"button" if button else "label"}"{mark}>')
        for line in text.split("\n"):
            if button:
                parts.append(f'<rect x="20" y="{y - 17}" width="320" height="24" rx="5" fill="#e1e8f0"/>')
            parts.append(f'<text x="26" y="{y}" font-size="14">{escape(line)}</text>')
            y += 26
        parts.append("</g>")
    parts.extend(("</g>", "</svg>", ""))
    return "\n".join(parts).encode()


def protocol_child(boot, replies):
    commands = repr(replies)
    program = f"""import sys
i,o=sys.stdin.buffer,sys.stdout.buffer
o.write({boot!r});o.flush()
for expected,payload in {commands}:
 if i.readline()!=expected: raise SystemExit(3)
 o.write(payload);o.flush()
"""
    return subprocess.Popen([sys.executable, "-I", "-B", "-c", program],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))


class Framing(unittest.TestCase):
    def test_true_unicode_xml_entities_and_rows(self):
        stream = BytesIO(wire(svg(extra="<text></text>")) + b"untouched")
        self.assertEqual(read_frame(stream, "boot"), Frame("boot", b"a" * 72, 13, "Chào ☀ <tap>&\n"))
        self.assertEqual(stream.read(), b"untouched")

    def test_refusal_is_not_frame(self):
        with self.assertRaisesRegex(Rejected, "listener"):
            read_frame(BytesIO(b"REJECT listener\n"), "click")
        with self.assertRaises(ProtocolError):
            read_frame(BytesIO(b"REJECT surprise\n"), "click")

    def test_duplicate_title_in_body_is_guest_text(self):
        self.assertEqual(read_frame(BytesIO(wire(svg("Portable Activity"))), "boot").label,
                         "Portable Activity")

    def test_invalid_shape_and_containers(self):
        for bad in (svg().replace(b"Portable Activity", b"Wrong"),
                    svg('<text>embedded</text>'), b"<!DOCTYPE boom>\n" + svg(),
                    b"<?xml version='1.0'?>\n" + svg(), svg("a" * 37),
                    svg().replace(b"<rect/>", b"<g/>"), svg()[:-1], svg().replace(b"tap", b"\xff")):
            with self.subTest(bad=bad), self.assertRaises(ProtocolError):
                read_frame(BytesIO(wire(bad)), "boot")

    def test_invalid_header_or_body_length(self):
        s = svg()
        for bad in (wire(s, kind=b"state"), wire(s, steps=b"0"), wire(s, steps=b"4097"),
                    wire(s, token=b"A"*72), wire(s, token=b"b"*71),
                    wire(s, length=MAX_SVG+1), wire(s, length=len(s)+1), wire(s)[:130]):
            with self.subTest(bad=bad[:100]), self.assertRaises(ProtocolError):
                read_frame(BytesIO(bad), "boot")

    def test_state_zero_steps_only(self):
        self.assertEqual(read_frame(BytesIO(wire(svg(), kind=b"state", steps=b"0")), "state").steps, 0)
        with self.assertRaises(ProtocolError):
            read_frame(BytesIO(wire(svg(), kind=b"state")), "state")

    def test_exact_child_framing_click_refusal_recovery_and_acknowledged_close(self):
        boot = wire(svg("boot"))
        clicked = wire(svg("new &amp; matched"), kind=b"click", steps=b"3")
        program = f"""import sys
i,o=sys.stdin.buffer,sys.stdout.buffer
def send(body):
 o.write(body);o.flush()
send({boot!r})
expected=b'CLICK '+b'a'*72+b' 1024\\n'
if i.readline()!=expected: raise SystemExit(2)
send(b'REJECT listener\\n')
if i.readline()!=expected: raise SystemExit(3)
send({clicked!r})
if i.readline()!=b'CLOSE\\n': raise SystemExit(4)
send(b'CLOSED\\n')
"""
        child = subprocess.Popen([sys.executable, "-I", "-B", "-c", program],
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                 creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        p = Pipe(child)
        good = False
        try:
            self.assertEqual(p.boot().label, "boot")
            with self.assertRaisesRegex(Rejected, "listener"):
                p.click()
            self.assertEqual(p.click().label, "new & matched")
            good = True
        finally:
            p.close(good)
        self.assertEqual(child.returncode, 0)

    def test_grouped_rows_geometry_legacy_and_action_privacy(self):
        token = "b" * 72
        frame = read_frame(BytesIO(wire(grouped([(False, None, "Chào & ☀"),
                                                  (True, token, "Línea\nsegunda"),
                                                  (True, None, "")]))), "boot")
        self.assertEqual(frame.rows, (Row("Chào & ☀", False),
                                      Row("Línea\nsegunda", True, token.encode()), Row("", True)))
        self.assertEqual(frame.label, "Chào & ☀\nLínea\nsegunda\n")
        self.assertFalse(frame.can_back)
        self.assertNotIn(token, repr(frame))
        self.assertNotIn("a" * 72, repr(frame))
        self.assertEqual(read_frame(BytesIO(wire(svg())), "boot").rows, ())

    def test_grouped_rejects_unknown_geometry_markup_private_routes_and_budgets(self):
        token = "b" * 72
        valid = grouped([(False, None, "Title"), (True, token, "Button")])
        for malformed in (
            valid.replace(b'data-kind="label"', b'data-kind="label" data-action="' + token.encode() + b'"'),
            valid.replace(token.encode(), b"a" * 72),
            valid.replace(token.encode(), b"B" * 72),
            valid.replace(b'height="24"', b'height="25"'),
            valid.replace(b'<text x="26" y="130"', b'<text onclick="x" x="26" y="130"'),
            valid.replace(b'Button</text>', b'<tspan>Button</tspan></text>'),
            valid.replace(b'<g data-kind="label">', b'<g data-kind="label" data-route="x">'),
            valid.replace(b'<g data-kind="label">', b'<g data-kind="label" xmlns:x="urn:unknown">'),
            valid.replace(b'Button</text>', b'Button</text><script/>'),
            valid.replace(b'Button</text>', b'Button</text>literal tail'),
            grouped([(True, token, "One"), (True, token, "Two")]),
            grouped([(False, None, "a" * 37)]),
            grouped([(False, None, "a")] * 20),
            valid.decode().encode("utf-16-be"),
        ):
            with self.assertRaises(ProtocolError) as error:
                read_frame(BytesIO(wire(malformed)), "boot")
            self.assertNotIn(token, str(error.exception))
        self.assertEqual(read_frame(BytesIO(wire(valid, kind=b"back", steps=b"0")), "back").steps, 0)
        with self.assertRaises(ProtocolError):
            read_frame(BytesIO(wire(valid, kind=b"back", steps=b"1")), "back")

    def test_real_subprocess_structured_identity_refusals_observed_back_and_fresh_route(self):
        first, second, restored = "b" * 72, "c" * 72, "d" * 72
        summary_marker, back_marker = b"e" * 72, b"f" * 72
        settings = grouped([(False, None, "same"), (True, first, "same"), (True, second, "same")])
        summary = grouped([(False, None, "Unrelated title")])
        replay = grouped([(False, None, "same"), (True, restored, "same")])
        commands = [
            (b"CLICK " + second.encode() + b" 1024\n", b"REJECT fuel\n"),
            (b"CLICK " + second.encode() + b" 1024\n", wire(summary, b"click", b"9", summary_marker)),
            (b"BACK " + summary_marker + b"\n", b"REJECT runtime\n"),
            (b"BACK " + summary_marker + b"\n", wire(replay, b"back", b"0", back_marker)),
            (b"CLICK " + restored.encode() + b" 1024\n", wire(replay, b"click", b"3", back_marker)),
            (b"CLOSE\n", b"CLOSED\n"),
        ]
        child = protocol_child(wire(settings), commands)
        pipe = Pipe(child)
        good = False
        try:
            boot = pipe.boot()
            for frame, row in [(replace(boot), 2), (boot, 0), (boot, True), (None, None), (boot, -1)]:
                with self.assertRaises(Rejected):
                    pipe.click(frame, row)
            with self.assertRaises(Rejected):
                pipe.back(boot)
            with self.assertRaisesRegex(Rejected, "fuel"):
                pipe.click(boot, 2)
            self.assertIs(pipe.frame, boot)
            destination = pipe.click(boot, 2)
            self.assertEqual(destination.label, "Unrelated title")
            self.assertTrue(destination.can_back)
            with self.assertRaises(Rejected):
                pipe.click(boot, 2)
            with self.assertRaises(Rejected):
                pipe.back(replace(destination))
            with self.assertRaisesRegex(Rejected, "runtime"):
                pipe.back(destination)
            self.assertIs(pipe.frame, destination)
            returned = pipe.back(destination)
            self.assertFalse(returned.can_back)
            self.assertEqual(returned.steps, 0)
            with self.assertRaises(Rejected):
                pipe.click(boot, 1)
            self.assertFalse(pipe.click(returned, 1).can_back)
            good = True
        finally:
            pipe.close(good)
        self.assertEqual(child.returncode, 0)

    def test_back_rejects_old_header_and_action_routes_from_both_frames(self):
        source_action = "b" * 72
        source = grouped([(True, source_action, "Go")])
        summary = grouped([(False, None, "Arrived")])
        summary_marker = b"c" * 72
        fresh_marker, fresh_action = b"d" * 72, "e" * 72
        for marker, action in [(b"a" * 72, fresh_action), (summary_marker, fresh_action),
                               (fresh_marker, source_action), (fresh_marker, summary_marker.decode())]:
            child = protocol_child(wire(source), [
                (b"CLICK " + source_action.encode() + b" 1024\n",
                 wire(summary, b"click", b"7", summary_marker)),
                (b"BACK " + summary_marker + b"\n",
                 wire(grouped([(True, action, "Go")]), b"back", b"0", marker)),
            ])
            pipe = Pipe(child)
            try:
                boot = pipe.boot()
                current = pipe.click(boot, 0)
                self.assertTrue(current.can_back)
                with self.assertRaises(ProtocolError) as failure:
                    pipe.back(current)
                self.assertFalse(isinstance(failure.exception, Rejected))
                self.assertIs(pipe.frame, current)
            finally:
                pipe.close(False)

    def test_controller_queues_exact_frame_requests_and_recovers_stale_locally(self):
        token, after_token = "b" * 72, "c" * 72
        original = grouped([(True, token, "Go")])
        destination = grouped([(False, None, "Arrived")])
        returned = grouped([(True, after_token, "Go")])
        marker = b"d" * 72
        child = protocol_child(wire(original), [
            (b"CLICK " + token.encode() + b" 1024\n", wire(destination, b"click", b"7", marker)),
            (b"BACK " + marker + b"\n", wire(returned, b"back", b"0", b"e" * 72)),
            (b"CLOSE\n", b"CLOSED\n"),
        ])
        try:
            with patch.object(Pipe, "launch", return_value=Pipe(child)) as launch:
                controller = Controller(Path("explicit-settings.apk"))
                controller.start()
                boot = controller.notices.get(timeout=4).frame
                self.assertTrue(controller.click(replace(boot), 0))
                self.assertEqual(controller.notices.get(timeout=4).kind, "reject")
                self.assertTrue(controller.click(boot, 0))
                next_frame = controller.notices.get(timeout=4).frame
                self.assertTrue(next_frame.can_back)
                self.assertTrue(controller.back(next_frame))
                self.assertEqual(controller.notices.get(timeout=4).frame.kind, "back")
                launch.assert_called_once_with(Path("explicit-settings.apk"))
                controller.close()
                controller.thread.join(timeout=5)
                self.assertFalse(controller.thread.is_alive())
                self.assertEqual(controller.notices.get(timeout=4).kind, "closed")
        finally:
            if child.poll() is None:
                child.kill()
                child.wait()

    def test_explicit_pin_checks_exact_size_and_passes_pin_to_signed_worker(self):
        with TemporaryDirectory() as tmp:
            apk = Path(tmp) / "settings-summary.apk"
            apk.write_bytes(b"x" * (adapter.SETTINGS_SIZE - 1))
            with patch.object(adapter.subprocess, "Popen") as launch:
                with self.assertRaises(ProtocolError):
                    Pipe.launch(apk, exe=Path(tmp) / "runtime.exe")
                launch.assert_not_called()
                apk.write_bytes(b"x" * adapter.SETTINGS_SIZE)
                with self.assertRaises(ProtocolError):
                    Pipe.launch(apk)
                with patch.object(adapter.hashlib, "sha256") as fingerprint:
                    fingerprint.return_value.hexdigest.return_value = adapter.SETTINGS_PIN
                    Pipe.launch(apk, exe=Path(tmp) / "runtime.exe")
                self.assertEqual(launch.call_args.args[0],
                                 [str((Path(tmp) / "runtime.exe").resolve()),
                                  "apk-portable-input-verified", str(apk.resolve()),
                                  adapter.SETTINGS_PIN])

    def test_timeout_terminates_blocked_own_child(self):
        child = subprocess.Popen([sys.executable, "-I", "-B", "-c", "import time; time.sleep(12)"],
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                 creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        p = Pipe(child, timeout=0.25)
        started = time.monotonic()
        try:
            with self.assertRaises(ProtocolError):
                p.boot()
        finally:
            p.close(False)
        self.assertIsNotNone(child.returncode)
        self.assertLess(time.monotonic() - started, 5.0)
        self.assertTrue(child.stdin.closed and child.stdout.closed)


if __name__ == "__main__":
    unittest.main()
