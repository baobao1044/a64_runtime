"""Offline integrity and exact-content controls; no Windows execution here."""
import stat
import tempfile
import unittest
from pathlib import Path
import zipfile

import pack_demo as pack


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        self.workspace = tempfile.TemporaryDirectory()
        self.addCleanup(self.workspace.cleanup)
        self.root = Path(self.workspace.name)
        self.files = {name: name.encode("ascii") for name in pack.PAYLOAD}
        self.archive = self.root / pack.ZIPNAME
        pack.write_archive(self.archive, self.files, {"source_commit": pack.SOURCE})

    def test_roundtrip_and_external_digest_mismatch(self):
        checksum = pack.digest(self.archive.read_bytes())
        observed, record = pack.read_archive(self.archive, checksum)
        self.assertEqual(set(observed), pack.ALL_FILES)
        self.assertEqual(record["source_commit"], pack.SOURCE)
        self.assertEqual({name: observed[name] for name in self.files}, self.files)
        with self.assertRaisesRegex(ValueError, "downloaded ZIP"):
            pack.read_archive(self.archive, "0" * 64)

    def test_refuse_unrelated_members_when_building_or_reading(self):
        with self.assertRaisesRegex(ValueError, "unexpected payload"):
            pack.write_archive(self.root / "other.zip",
                               dict(self.files, **{"unrelated.txt": b"not packaged"}), {})
        with zipfile.ZipFile(self.archive, "a") as z:
            z.writestr("unrelated.txt", b"not packaged")
        with self.assertRaisesRegex(ValueError, "unexpected ZIP file set"):
            pack.read_archive(self.archive, None)

    def test_refuse_changed_member_even_with_exact_names(self):
        changed = self.root / "changed.zip"
        with zipfile.ZipFile(self.archive) as source, zipfile.ZipFile(changed, "x") as out:
            for row in source.infolist():
                data = source.read(row)
                if row.filename == "START-HERE.txt":
                    data += b"changed\n"
                out.writestr(row, data)
        with self.assertRaisesRegex(ValueError, "member checksum"):
            pack.read_archive(changed, None)

    def test_refuse_non_regular_member_even_with_exact_names(self):
        changed = self.root / "non-regular.zip"
        with zipfile.ZipFile(self.archive) as source, zipfile.ZipFile(changed, "x") as out:
            for row in source.infolist():
                data = source.read(row)
                if row.filename == "START-HERE.txt":
                    row.external_attr = (stat.S_IFLNK | 0o777) << 16
                out.writestr(row, data)
        with self.assertRaisesRegex(ValueError, "unexpected ZIP member type"):
            pack.read_archive(changed, None)


if __name__ == "__main__":
    unittest.main()
