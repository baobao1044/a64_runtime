"""Offline Windows widget regression: use real Tk callbacks and Rust processes.
The window is withdrawn so the test neither takes the mouse nor changes focus.
Run from the checkout: py -3 -B runtime_frontend/test_widgets.py -v
"""
import tempfile
import time
import tkinter as tk
import unittest
from pathlib import Path
from controller import LABELS, DEMOS
from window import Window


class WindowEvents(unittest.TestCase):
    def setUp(self):
        self.root = tk.Tk()
        self.root.withdraw()
        self.window = Window(self.root)

    def tearDown(self):
        self.window.close()

    def run_action(self, path, which):
        w = self.window
        w.select(path)
        action = getattr(w, which)
        self.assertTrue(action.instate(["!disabled"]))
        action.invoke()
        self.assertIsNotNone(w.worker)
        self.assertTrue(w.stop.instate(["!disabled"]))
        deadline = time.monotonic() + 20
        while w.worker is not None and time.monotonic() < deadline:
            self.root.update()
            time.sleep(.004)
        self.assertIsNone(w.worker, "runtime did not return to idle")
        self.assertTrue(w.stop.instate(["disabled"]))
        return w.value.get()

    def test_repeated_real_button_actions(self):
        cases = (
            (LABELS[0], "inspect", "Caf\xe9 42 \u2600"),
            (LABELS[1], "inspect", "Ch\xe0o 99 \u2602"),
            (list(DEMOS)[0], "demo", "42"),
            (list(DEMOS)[1], "demo", "99"),
        )
        for _ in range(4):
            for path, button, expected in cases:
                with self.subTest(path=path.name, action=button):
                    self.assertEqual(self.run_action(path, button), expected)

    def test_failed_job_does_not_poison_next_action(self):
        with tempfile.TemporaryDirectory() as directory:
            broken = Path(directory) / "bad.apk"
            broken.write_bytes(b"not a zip")
            result = self.run_action(broken, "inspect")
            self.assertNotIn(result, ("42", "99", "Ch\xe0o 99 \u2602", "Caf\xe9 42 \u2600"))
            self.assertTrue(self.window.demo.instate(["disabled"]))
            self.assertIn("Runtime exit", self.window.log.get("1.0", "end"))
            self.assertEqual(self.run_action(LABELS[0], "inspect"), "Caf\xe9 42 \u2600")


if __name__ == "__main__":
    unittest.main()

