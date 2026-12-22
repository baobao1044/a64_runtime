"""Offline controls for the owned Android reference harness; no real adb."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import owned_android_reference as probe


class HarnessTests(unittest.TestCase):
    def test_extract_centers_and_ignore_decor_and_foreign_text(self):
        data = f'''<?xml version="1.0" encoding="UTF-8"?>
        <hierarchy><node package="{probe.PACKAGE}" text="Settings">
          <node package="{probe.PACKAGE}" resource-id="android:id/content">
            <node package="{probe.PACKAGE}" text="Settings"/>
            <node package="other.app" text="Summary: 2"/>
            <node package="{probe.PACKAGE}" text="0"/>
            <node package="{probe.PACKAGE}" text="Increment" enabled="true" clickable="true"
              class="android.widget.Button" bounds="[20,50][41,70]"/>
          </node>
        </node></hierarchy>'''.encode()
        self.assertEqual(probe.hierarchy(data, (100, 150)),
                         (["Settings", "0", "Increment"], {"Increment": (30, 60)}))
        for body in (data.replace(b'clickable="true"', b'clickable="false"'),
                     data.replace(b'[41,70]', b'[101,70]'),
                     data.replace(b'text="0"', b'text="Settings"'),
                     b'<!DOCTYPE hierarchy><hierarchy/>'):
            with self.subTest(body=body), self.assertRaises(probe.ProbeError):
                probe.hierarchy(body, (100, 150))

    def test_invalid_serial_and_wrong_pin_fail_without_adb(self):
        for serial in (None, "", "10.0.0.1:5555", "-s", "two words", "physical-serial"):
            with self.assertRaises(probe.ProbeError):
                probe.Adb("adb", serial)
        with tempfile.TemporaryDirectory() as tmp:
            apk, out = Path(tmp) / "owned.apk", Path(tmp) / "result.json"
            apk.write_bytes(b"wrong")
            with patch.object(probe.subprocess, "run") as adb:
                self.assertEqual(probe.main(["--serial", "emulator-5554", "--apk",
                                             str(apk), "--out", str(out)]), 1)
                adb.assert_not_called()
            self.assertIn("apk-pin-mismatch", out.read_text())

    def test_report_never_replaces_the_apk_or_an_existing_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            existing = Path(tmp) / "owned.apk"
            existing.write_bytes(b"do not replace")
            with patch.object(probe, "run") as execute:
                self.assertEqual(probe.main(["--serial", "emulator-5554", "--apk",
                                             str(existing), "--out", str(existing)]), 1)
                execute.assert_not_called()
            self.assertEqual(existing.read_bytes(), b"do not replace")

    def test_adb_calls_always_target_selected_serial(self):
        with patch.dict(probe.os.environ, {"ADB_SERVER_SOCKET": "tcp:not-default:9999"}):
            adb = probe.Adb("adb", "emulator-5554")
        with patch.object(probe.subprocess, "run") as run:
            adb.run("get-state")
        self.assertEqual(run.call_args.args[0], ["adb", "-s", "emulator-5554", "get-state"])
        self.assertNotIn("ADB_SERVER_SOCKET", run.call_args.kwargs["env"])

    def test_activity_normalization_and_ambiguity(self):
        adb = unittest.mock.Mock()
        reference = probe.Reference(adb, (100, 100))
        adb.checked.return_value = (b"topResumedActivity=ActivityRecord{a u0 "
                                    b"example.settingssummary/.SummaryActivity t10}\n"
                                    b"mResumedActivity: ActivityRecord{a u0 "
                                    b"example.settingssummary/example.settingssummary.SummaryActivity t10}\n")
        self.assertEqual(reference.current_activity(), probe.SUMMARY)
        adb.checked.return_value += (b"mResumedActivity: ActivityRecord{a u0 "
                                     b"example.settingssummary/.SettingsActivity t10}\n")
        self.assertIsNone(reference.current_activity())


if __name__ == "__main__":
    unittest.main()
