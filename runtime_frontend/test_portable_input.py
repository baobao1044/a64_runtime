"""Offline, no APK or GUI: byte framing, refusal, and timeout/reaping checks."""
from io import BytesIO
import subprocess
import sys
import time
import unittest

from portable_input import Frame, MAX_SVG, Pipe, ProtocolError, Rejected, read_frame


def svg(label="Chào ☀ &lt;tap&gt;&amp;", extra=""):
    return ('<svg xmlns="http://www.w3.org/2000/svg"><rect/><rect/><rect/>'
            '<g><text>Portable Activity</text><text>' + label + '</text>' + extra + '</g></svg>\n').encode()


def wire(body, kind=b"boot", steps=b"13", token=b"a" * 72, length=None):
    return (b"FRAME " + kind + b" " + token + b" " + steps + b" "
            + str(len(body) if length is None else length).encode() + b"\n" + body)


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
