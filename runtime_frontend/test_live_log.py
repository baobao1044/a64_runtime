"""Read-only tail checks with temporary files, without creating a Tk root."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from live_log import CHECK_BYTES, LogTail, MAX_READ, Update


class TailTest(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "log.txt"
        self.tail = LogTail(self.path)

    def test_recent_append_two_ticks_then_truncate(self):
        self.path.write_bytes(b"start\r\n" + ("older\r\n" * MAX_READ).encode() + b"last\r\n")
        first = self.tail.poll()
        self.assertTrue(first.reset)
        self.assertFalse(first.pending)
        self.assertLessEqual(len(first.text), MAX_READ)
        self.assertFalse(first.text.startswith("start"))
        self.assertTrue(first.text.endswith("last\n"))

        utf8 = "Chào ☂".encode("utf-8")
        with self.path.open("ab") as fp:
            fp.write(utf8[:-1])
        self.assertEqual(self.tail.poll(), Update("Chào "))
        with self.path.open("ab") as fp:
            fp.write(utf8[-1:] + b"\r\n")
        self.assertEqual(self.tail.poll(), Update("☂\n"))
        self.assertEqual(self.tail.poll(), Update())

        self.path.write_bytes(b"fresh\n")
        self.assertEqual(self.tail.poll(), Update("fresh\n", reset=True))
        self.assertEqual(self.path.read_bytes(), b"fresh\n")

    def test_initial_tail_skips_only_the_split_crlf_separator(self):
        # The bounded first window has room for the trailing LF but not its CR.
        capacity = MAX_READ - CHECK_BYTES - 1
        prefix = b"older\r\n" * CHECK_BYTES + b"last hidden line\r"
        for blank in (b"", b"\r\n"):
            with self.subTest(real_blank=bool(blank)):
                row, ending = b"recent\r\n", b"last\r\n"
                whole, short = divmod(capacity - 1 - len(blank) - len(ending), len(row))
                suffix = blank + row * whole + b" " * short + ending
                self.path.write_bytes(prefix + b"\n" + suffix)
                tail = LogTail(self.path)
                expected = suffix.decode("ascii").replace("\r\n", "\n")
                self.assertEqual(tail.poll(), Update(expected, reset=True))

                with self.path.open("ab") as fp:
                    fp.write(b"appended\r")
                self.assertEqual(tail.poll(), Update("appended"))
                with self.path.open("ab") as fp:
                    fp.write(b"\n\r\nnext\r\n")
                self.assertEqual(tail.poll(), Update("\n\nnext\n"))
                self.assertEqual(tail.poll(), Update())

    def test_truncate_to_bounded_window_preserves_only_real_blank_lines(self):
        # The second view still exceeds the window, but the original file was
        # longer: poll detects the in-place truncate by size before seam reads.
        seed = b"old row\r\n" * MAX_READ
        capacity = MAX_READ - CHECK_BYTES - 1
        hidden = b"hidden\r\n" * CHECK_BYTES + b"last hidden row"
        for previous, real_blank in ((b"\r", b""), (b"\r", b"\r\n"), (b"\n", b"")):
            with self.subTest(previous=previous, real_blank=real_blank):
                self.path.write_bytes(seed)
                tail = LogTail(self.path)
                self.assertTrue(tail.poll().reset)
                # The first byte inside the window is LF. After CR it belongs
                # to the old separator; after LF it is a genuine empty line.
                start, end = b"recent\r\n", b"\r\nlast\r\n"
                padding = b"x" * (capacity - 1 - len(real_blank + start + end))
                suffix = real_blank + start + padding + end
                rewritten = hidden + previous + b"\n" + suffix
                self.path.write_bytes(rewritten)
                expected = ("\n" if previous == b"\n" else "") + suffix.decode("ascii").replace(
                    "\r\n", "\n"
                )
                update = tail.poll()
                self.assertTrue(update.reset)
                self.assertFalse(update.pending or update.waiting)
                self.assertEqual(update.text[:12], expected[:12])
                self.assertEqual(update.text, expected)
                self.assertEqual(self.path.read_bytes(), rewritten)
                with self.path.open("ab") as fp:
                    fp.write(b"after\r\n")
                self.assertEqual(tail.poll(), Update("after\n"))
                self.assertEqual(tail.poll(), Update())

    def test_large_append_has_per_tick_bound_and_catches_up(self):
        self.path.write_bytes(b"header\n")
        self.tail.poll()
        contents = b"a" * MAX_READ + b"\ndone\n"
        with self.path.open("ab") as fp:
            fp.write(contents)
        first, second = self.tail.poll(), self.tail.poll()
        self.assertTrue(first.pending)
        self.assertFalse(second.pending)
        self.assertLessEqual(len(first.text), MAX_READ)
        self.assertEqual(first.text + second.text, contents.decode())

    def test_missing_replaced_and_regrown(self):
        self.assertEqual(self.tail.poll(), Update(waiting=True))
        self.path.write_bytes(b"old\n")
        self.assertEqual(self.tail.poll(), Update("old\n", reset=True))
        replacement = self.path.with_name("new.txt")
        replacement.write_bytes(b"new file content\n")
        replacement.replace(self.path)
        self.assertEqual(self.tail.poll(), Update("new file content\n", reset=True))
        new_text = "x" * CHECK_BYTES + "\n"
        self.path.write_text(new_text, encoding="utf-8", newline="\n")
        self.assertEqual(self.tail.poll(), Update(new_text, reset=True))
        self.path.unlink()
        self.assertEqual(self.tail.poll(), Update(waiting=True))
        self.path.write_bytes(b"returned\n")
        self.assertEqual(self.tail.poll(), Update("returned\n", reset=True))


if __name__ == "__main__":
    unittest.main()
