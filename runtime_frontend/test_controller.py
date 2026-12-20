"""Headless child-process smoke tests. No Tk toplevels are created."""
import sys
import tempfile
import threading
import unittest
from pathlib import Path

from controller import ActionError, DEMOS, LABELS, _invoke, perform


class Actions(unittest.TestCase):
    def act(self, mode, path):
        return perform(mode, path, threading.Event())

    def test_inspector_changes_with_input(self):
        # Independent expected AAPT2 default resources, never used in UI.
        for apk, expected in zip(LABELS, ("Caf\xe9 42 \u2600", "Ch\xe0o 99 \u2602")):
            with self.subTest(apk=apk):
                self.assertEqual(self.act("inspect", apk).value, expected)

    def test_real_guest_changes_with_fixture(self):
        for apk, expected in zip(DEMOS, ("42", "99")):
            with self.subTest(apk=apk):
                result = self.act("demo", apk)
                self.assertEqual(result.value, expected)
                self.assertIn(f'text="{expected}"', result.details)
                self.assertRegex(result.details, r"guest_steps=[1-9]\d*")

    def test_bad_or_missing_apk(self):
        with tempfile.TemporaryDirectory() as temp:
            bad = Path(temp) / "bad.apk"
            with self.assertRaisesRegex(ActionError, "not found"):
                self.act("inspect", bad)
            bad.write_bytes(b"not an APK")
            with self.assertRaisesRegex(ActionError, "Runtime exit"):
                self.act("inspect", bad)
            with self.assertRaisesRegex(ActionError, "limited"):
                self.act("demo", bad)
            bad.write_bytes(next(iter(DEMOS)).read_bytes())
            with self.assertRaisesRegex(ActionError, "limited"):
                self.act("demo", bad)

    def test_timeout_cancel_and_output_cap(self):
        def child(code, event=None, t=2):
            return _invoke([sys.executable, "-c", code], event or threading.Event(), t)
        with self.assertRaisesRegex(ActionError, "time limit"):
            child("import time;time.sleep(5)", t=.12)
        e = threading.Event()
        t = threading.Timer(.12, e.set)
        t.start()
        try:
            with self.assertRaisesRegex(ActionError, "Cancelled"):
                child("import time;time.sleep(5)", e)
        finally:
            t.join()
        with self.assertRaisesRegex(ActionError, "output exceeded"):
            child("import sys;sys.stdout.buffer.write(b'x'*100000)")


if __name__ == "__main__":
    unittest.main()
