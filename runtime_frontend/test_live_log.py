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

    def test_full_single_line_that_fits_the_reset_read_budget(self):
        for size in (MAX_READ - CHECK_BYTES, MAX_READ - CHECK_BYTES + 1, MAX_READ):
            with self.subTest(size=size):
                content = b"x" * (size - 1) + b"\n"
                self.path.write_bytes(content)
                tail = LogTail(self.path)
                first = tail.poll()
                self.assertEqual(len(first.text), size)
                self.assertEqual(first, Update(content.decode("ascii"), reset=True))
                self.assertEqual(tail.poll(), Update())
                self.assertEqual(self.path.read_bytes(), content)
                with self.path.open("ab") as fp:
                    fp.write(b"after\n")
                self.assertEqual(tail.poll(), Update("after\n"))
                self.assertEqual(tail.poll(), Update())

    def test_warm_rewrite_of_fitting_log_delivers_the_entire_new_line(self):
        original = b"a" * (MAX_READ - 1) + b"\n"
        for change in ("head", "seam", "overlap"):
            with self.subTest(change=change):
                old = original if change != "overlap" else b"a" * (CHECK_BYTES + 63) + b"\n"
                self.path.write_bytes(old)
                tail = LogTail(self.path)
                self.assertEqual(tail.poll(), Update(old.decode(), reset=True))
                identity = self.path.stat().st_ino

                if change == "head":
                    replacement = b"b" + original[1:]
                elif change == "seam":
                    replacement = original[:-2] + b"b\n"
                else:
                    replacement = original
                self.path.write_bytes(replacement)
                self.assertEqual(self.path.stat().st_ino, identity)
                first = tail.poll()
                self.assertTrue(first.reset and first.pending and first.text)
                rest = tail.poll()
                self.assertFalse(rest.reset or rest.pending or rest.waiting)
                self.assertEqual(first.text + rest.text, replacement.decode())
                self.assertEqual(tail.poll(), Update())
                with self.path.open("ab") as fp:
                    fp.write(b"after\n")
                self.assertEqual(tail.poll(), Update("after\n"))
                self.assertEqual(self.path.read_bytes(), replacement + b"after\n")

    def test_byte_order_mark_is_a_signature_only_at_file_start(self):
        bom = b"\xef\xbb\xbf"
        # The real byte-zero signature can arrive across two polls.
        self.path.write_bytes(bom[:2])
        self.assertEqual(self.tail.poll(), Update(reset=True))
        with self.path.open("ab") as fp:
            fp.write(bom[2:] + b"first\n" + bom + b"appended\n")
        self.assertEqual(self.tail.poll(), Update("first\n\ufeffappended\n"))

        capacity = MAX_READ - CHECK_BYTES - 1
        hidden = b"p" * (CHECK_BYTES + 1) + b"\n"
        record = bom + b"section\r\n"
        retained = record + b"x" * (capacity - len(record) - 1) + b"\n"
        content = hidden + retained
        self.assertEqual(len(content), MAX_READ + 1)
        self.path.write_bytes(content)
        tail = LogTail(self.path)
        first = tail.poll()
        expected = retained.decode("utf-8").replace("\r\n", "\n")
        self.assertEqual(first.text[:8], "\ufeffsection")
        self.assertEqual(first, Update(expected, reset=True))
        self.assertEqual(tail.poll(), Update())
        self.assertEqual(self.path.read_bytes(), content)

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

    def test_bounded_reset_uses_first_complete_universal_newline(self):
        capacity = MAX_READ - CHECK_BYTES - 1
        # A valid UTF-8 code point straddles the start of the bounded window,
        # inside an old record. The first complete separator follows its tail.
        hidden = b"older\n" + b"h" * CHECK_BYTES + b"previous prefix \xf0\x9f"
        dropped = b"\x98\x82 previous suffix"
        cases = (
            (b"\n", "one-β\n\nthree\n".encode(), "one-β\n\nthree\n", b"\nlast\n", "\nlast\n"),
            (b"\r\n", "one-β\r\n\r\nthree\r\n".encode(), "one-β\n\nthree\n", b"\r\nlast\r\n", "\nlast\n"),
            (b"\r", "one-β\r\rthree\nfour\r\n".encode(), "one-β\n\nthree\nfour\n", b"\nlast\n", "\nlast\n"),
            (b"\r", "one-β\r\rthree\r".encode(), "one-β\n\nthree\n", b"\rlast-partial", "\nlast-partial"),
        )
        for shrink in (False, True):
            for first_sep, begin, expected_begin, end, expected_end in cases:
                with self.subTest(shrink=shrink, separator=first_sep, end=end):
                    tail = LogTail(self.path)
                    if shrink:
                        self.path.write_bytes(b"old\n" * MAX_READ)
                        self.assertTrue(tail.poll().reset)
                    pad = capacity - len(dropped + first_sep + begin + end)
                    self.assertGreater(pad, 0)
                    raw = dropped + first_sep + begin + b"z" * pad + end
                    self.assertEqual(len(raw), capacity)
                    rewritten = hidden + raw
                    rewritten.decode("utf-8")  # The file itself is valid UTF-8.
                    self.path.write_bytes(rewritten)
                    expected = expected_begin + "z" * pad + expected_end
                    update = tail.poll()
                    self.assertTrue(update.reset)
                    self.assertFalse(update.pending or update.waiting)
                    self.assertEqual(update.text[:30], expected[:30])
                    self.assertEqual(update, Update(expected, reset=True))
                    self.assertEqual(self.path.read_bytes(), rewritten)
                    with self.path.open("ab") as fp:
                        fp.write(b"appended\r")
                    self.assertEqual(tail.poll(), Update("appended"))
                    with self.path.open("ab") as fp:
                        fp.write(b"\n\rnext\n")
                    self.assertEqual(tail.poll(), Update("\n\nnext\n"))
                    self.assertEqual(tail.poll(), Update())

    def test_bounded_giant_line_keeps_utf8_suffix_and_pending_final_cr(self):
        capacity = MAX_READ - CHECK_BYTES - 1
        hidden = b"old prefix " + b"h" * CHECK_BYTES + b"\xf0\x9f"
        for ending, appended in (
            (b"", b"\nnext\n"),
            (b"\r", b"\nnext\n"),
            (b"\r", b"next\n"),
        ):
            with self.subTest(ending=ending, appended=appended):
                # No confirmed separator inside the window. A final CR is
                # intentionally still pending for the universal-newline decoder.
                tail = LogTail(self.path)
                suffix = "g" * (capacity - 2 - len(ending))
                payload = hidden + b"\x98\x82" + suffix.encode() + ending
                payload.decode("utf-8")
                self.path.write_bytes(payload)
                self.assertEqual(tail.poll(), Update(suffix, reset=True))
                self.assertEqual(tail.poll(), Update())
                with self.path.open("ab") as fp:
                    fp.write(appended)
                self.assertEqual(tail.poll(), Update("\nnext\n"))
                self.assertEqual(tail.poll(), Update())
                self.assertEqual(self.path.read_bytes(), payload + appended)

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
