"""Headless tests. Set VMEM_BINDER_UI_REAL_TEST=1 for the built release worker."""

import os
import subprocess
import sys
import time
import unittest

try:
    from . import binder_ui_viewer as viewer
except ImportError:  # Also support direct execution of this test file.
    import binder_ui_viewer as viewer


def fake_worker(code, timeout=0.6):
    command = [sys.executable, "-I", "-B", "-u", "-c", code]
    return viewer._Protocol(subprocess.Popen(
        command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        bufsize=0, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    ), timeout=timeout)


HEADER = """import os, sys, time
print('READY', os.getpid())
print('FRAME boot text=-97 callback=4 taps=923')
"""

SCRIPTED = HEADER + """for line in sys.stdin:
    command = line.strip()
    if command == 'CLICK 1':
        print('FRAME 1 text=123 callback=-10 taps=-9')
        print('UITRACE 1 click=0,2,3 render=0,1,a')
    elif command == 'DISCONNECT':
        print('DISCONNECTED')
    elif command == 'STATE 2':
        print('FRAME 2 text=123 callback=0 taps=-9')
    elif command == 'RECONNECT':
        print('RECONNECTED')
    elif command == 'STATE 3':
        print('FRAME 3 text=123 callback=4 taps=-9')
    elif command == 'QUIT':
        print('BYE')
        break
    else:
        raise RuntimeError(command)
"""


class ProtocolTests(unittest.TestCase):
    def test_actual_fixture_matches_compiled_hash(self):
        viewer._verify_fixture()

    def test_frame_parser_never_computes_label_from_other_fields(self):
        frame = viewer.parse_frame("FRAME 2 text=-2147483648 callback=42 taps=2", "2")
        self.assertEqual(frame.text, "-2147483648")
        self.assertEqual((frame.callback, frame.taps), (42, 2))
        for bad in (
            "FRAME 2 text=2147483648 callback=42 taps=2",
            "FRAME 2 text=0 callback=-2147483649 taps=2",
            "FRAME 2 text=0 callback=4 taps=2147483648",
            "FRAME 2 text=+1 callback=42 taps=2",
            "FRAME 2 text=-0 callback=42 taps=2",
            "FRAME 2 text=012 callback=42 taps=2",
            "FRAME 2 text=7  callback=42 taps=2",
            "FRAME 2 text=7 callback=42 taps=2 %",
            "FRAME 20 text=7 callback=42 taps=2",
        ):
            with self.subTest(line=bad), self.assertRaises(viewer.ProtocolError):
                viewer.parse_frame(bad, "2")

    def test_single_live_child_receives_exact_commands_and_reaps_gracefully(self):
        worker = fake_worker(SCRIPTED)
        self.addCleanup(worker.close)
        self.assertEqual(worker.startup().text, "-97")
        pid = worker.process.pid
        reply = worker.command("CLICK")
        self.assertEqual(reply.frame.text, "123")
        self.assertIn("UITRACE 1", reply.trace)
        with self.assertRaises(viewer.ProtocolError):
            worker.command("RECONNECT")
        self.assertIsNone(worker.command("DISCONNECT").frame)
        state = worker.command("STATE").frame
        self.assertEqual((state.text, state.callback), ("123", 0))
        self.assertIsNone(worker.command("RECONNECT").frame)
        state = worker.command("STATE").frame
        self.assertEqual((state.text, state.callback), ("123", 4))
        self.assertEqual(worker.process.pid, pid)
        self.assertIsNone(worker.process.poll())
        worker.close(graceful=True)
        self.assertEqual(worker.process.poll(), 0)
        self.assertFalse(worker._reader.is_alive())

    def test_incomplete_replies_never_return_a_renderable_frame(self):
        for bad_trace in (
            b"UITRACE 2 click=0 render=0\n",
            b"UITRACE 1 click= render=0\n",
            b"UITRACE 1 click=00 render=0\n",
            b"UITRACE 1 click=0 render=" + b"a" * viewer.LINE_LIMIT + b"\n",
            b"UITRACE 1 click=0 render=\x00\n",
            b"UITRACE 1 click=0 render=0",
            b"",
        ):
            code = HEADER + "input()\nprint('FRAME 1 text=91 callback=4 taps=1')\n"
            code += f"sys.stdout.buffer.write({bad_trace!r}); sys.stdout.buffer.flush()\n"
            with self.subTest(trace=bad_trace):
                worker = fake_worker(code)
                try:
                    worker.startup()
                    with self.assertRaises(viewer.ProtocolError):
                        worker.command("CLICK")
                finally:
                    worker.close()
                self.assertIsNotNone(worker.process.poll())

    def test_ready_requires_owned_pid_and_second_line(self):
        for code in ("print('READY 1')", "import os; print('READY', os.getpid())"):
            worker = fake_worker(code)
            try:
                with self.assertRaises(viewer.ProtocolError):
                    worker.startup()
            finally:
                worker.close()
            self.assertIsNotNone(worker.process.poll())

    def test_hung_worker_timeout_and_no_orphan(self):
        worker = fake_worker(HEADER + "input()\ntime.sleep(9)\n", timeout=0.12)
        try:
            worker.startup()
            started = time.monotonic()
            with self.assertRaisesRegex(viewer.ProtocolError, "timeout"):
                worker.command("CLICK")
            self.assertLess(time.monotonic() - started, 1.0)
        finally:
            worker.close()
        self.assertFalse(worker._reader.is_alive())
        self.assertIsNotNone(worker.process.poll())

    def test_shutdown_timeout_stops_only_this_child(self):
        worker = fake_worker(HEADER + "input()\ntime.sleep(9)\n")
        worker.startup()
        with self.assertRaises(viewer.ProtocolError):
            worker.close(graceful=True)
        self.assertFalse(worker._reader.is_alive())
        self.assertIsNotNone(worker.process.poll())


@unittest.skipUnless(os.getenv("VMEM_BINDER_UI_REAL_TEST") == "1", "requires built 7N release worker")
class RealWorkerTests(unittest.TestCase):
    def test_persistent_real_worker_edit_sequence_and_reap(self):
        worker = viewer._Protocol.launch()
        self.addCleanup(worker.close)
        boot = worker.startup()
        self.assertEqual((boot.text, boot.callback, boot.taps), ("0", 42, 0))
        for label, taps in (("43", 1), ("44", 2)):
            result = worker.command("CLICK")
            self.assertEqual((result.frame.text, result.frame.callback, result.frame.taps), (label, 42, taps))
            self.assertIn("click=0,2,4,6,9 render=0,2,4,6,8,9,c,d,10", result.trace)
        self.assertIsNone(worker.command("DISCONNECT").frame)
        state = worker.command("STATE").frame
        self.assertEqual((state.text, state.callback, state.taps), ("44", 0, 2))
        self.assertEqual(worker.command("CLICK").frame.text, "3")
        self.assertIsNone(worker.command("RECONNECT").frame)
        state = worker.command("STATE").frame
        self.assertEqual((state.text, state.callback, state.taps), ("3", 42, 3))
        self.assertEqual(worker.command("CLICK").frame.text, "46")
        worker.close(graceful=True)
        self.assertEqual(worker.process.returncode, 0)

    def test_controller_thread_routes_button_command_and_shuts_down(self):
        controller = viewer.Controller()
        controller.start()
        try:
            boot = controller.notices.get(timeout=viewer.STARTUP_TIMEOUT + 1)
            self.assertEqual(boot.kind, "boot", boot.text)
            self.assertEqual(boot.frame.text, "0")
            self.assertTrue(controller.submit("CLICK"))
            reply = controller.notices.get(timeout=viewer.COMMAND_TIMEOUT + 1)
            self.assertEqual(reply.kind, "reply", reply.text)
            self.assertEqual(reply.reply.frame.text, "43")
        finally:
            controller.close()
            controller.join(viewer.QUIT_TIMEOUT + 2)
        closed = controller.notices.get(timeout=0.5)
        self.assertEqual(closed.kind, "closed", closed.text)
        self.assertFalse(controller._thread.is_alive())


if __name__ == "__main__":
    unittest.main()
