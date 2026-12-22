"""Stock Android reference for the immutable owned Settings / Summary APK."""
import argparse
import hashlib
import json
import os
import re
import subprocess
import time
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path

PACKAGE = "example.settingssummary"
SETTINGS = f"{PACKAGE}/.SettingsActivity"
SUMMARY = f"{PACKAGE}/.SummaryActivity"
SHA = "0aaed041ef79486c8eb000faa1540dcb685ac2dc7012af878cbc4190ec415dd9"
SIZE = 10359
LABELS = {"Settings", "Increment", "Show summary", "0", "1", "2", "3", "Summary: 2", "Summary: 3"}
SERIAL = re.compile(r"emulator-[0-9]{4,5}", re.ASCII)
BOUNDS = re.compile(r"\[([0-9]{1,5}),([0-9]{1,5})\]\[([0-9]{1,5}),([0-9]{1,5})\]", re.ASCII)
RESUMED = re.compile(
    r"(?m)^\s*(?:topResumedActivity|mResumedActivity|ResumedActivity)\s*[:=].*?"
    r"\bu[0-9]+ (" + re.escape(PACKAGE) + r"/(?:\.|" + re.escape(PACKAGE) +
    r"\.)(?:Settings|Summary)Activity)(?=\s|\})"
)


class ProbeError(Exception):
    """Only fixed, printable probe diagnostics may cross the evidence boundary."""


def pin(apk):
    try:
        with apk.open("rb") as fd:
            data = fd.read(SIZE + 1)
    except OSError:
        raise ProbeError("apk-unreadable") from None
    if len(data) != SIZE or hashlib.sha256(data).hexdigest() != SHA:
        raise ProbeError("apk-pin-mismatch")


class Adb:
    def __init__(self, executable, serial):
        if serial is None or not SERIAL.fullmatch(serial):
            raise ProbeError("explicit-local-emulator-serial-required")
        self.prefix = [executable, "-s", serial]
        self.env = os.environ.copy()
        for key in ("ADB_SERVER_SOCKET", "ANDROID_ADB_SERVER_ADDRESS", "ANDROID_ADB_SERVER_PORT",
                    "ADB_SERVER_PORT", "ADB_LOCAL_TRANSPORT_MAX_PORT", "ADB_VENDOR_KEYS"):
            self.env.pop(key, None)

    def run(self, *args, timeout=12):
        try:
            return subprocess.run(self.prefix + list(args), capture_output=True, timeout=timeout, env=self.env)
        except (OSError, subprocess.TimeoutExpired):
            raise ProbeError("adb-unavailable-or-timeout") from None

    def checked(self, *args, timeout=12):
        result = self.run(*args, timeout=timeout)
        if result.returncode:
            raise ProbeError("adb-command-failed")
        return result.stdout

    def attach(self):
        deadline = time.monotonic() + 75
        while time.monotonic() < deadline:
            try:
                if (self.checked("get-state", timeout=4).strip() == b"device"
                        and self.checked("shell", "getprop", "sys.boot_completed", timeout=4).strip() == b"1"):
                    return
            except ProbeError:
                pass
            time.sleep(1)
        raise ProbeError("stock-device-not-ready")


def center(bounds, screen):
    match = BOUNDS.fullmatch(bounds)
    if match is None:
        raise ProbeError("invalid-clickable-bounds")
    left, top, right, bottom = map(int, match.groups())
    if not (left < right <= screen[0] and top < bottom <= screen[1]):
        raise ProbeError("invalid-clickable-bounds")
    return ((left + right) // 2, (top + bottom) // 2)


def hierarchy(data, screen):
    if not data or len(data) > 256 * 1024 or b"<!" in data or b"\0" in data:
        raise ProbeError("invalid-hierarchy")
    try:
        root = ET.fromstring(data)
    except ET.ParseError:
        raise ProbeError("invalid-hierarchy") from None
    if root.tag != "hierarchy" or any(child.tag != "node" for child in root):
        raise ProbeError("invalid-hierarchy")
    content = []
    for index, node in enumerate(root.iter()):
        if index > 2048 or (index and node.tag != "node"):
            raise ProbeError("invalid-hierarchy")
        if (node.get("package") == PACKAGE
                and node.get("resource-id") == "android:id/content"):
            content.append(node)
    if not content:
        return [], {}
    if len(content) != 1:
        raise ProbeError("ambiguous-owned-content")
    labels, buttons = [], {}
    for node in content[0].iter("node"):
        if node.get("package") != PACKAGE:
            continue
        label = node.get("text", "")
        if label not in LABELS:
            continue
        if label in labels:
            raise ProbeError("ambiguous-known-label")
        labels.append(label)
        if label in ("Increment", "Show summary"):
            if (node.get("class") != "android.widget.Button" or node.get("enabled") != "true"
                    or node.get("clickable") != "true"):
                raise ProbeError("button-not-interactive")
            buttons[label] = center(node.get("bounds", ""), screen)
    return labels, buttons


class Reference:
    def __init__(self, adb, screen):
        self.adb, self.screen = adb, screen
        self.path = f"/data/local/tmp/owned-settings-{uuid.uuid4().hex}.xml"

    def current_activity(self):
        data = self.adb.checked("shell", "dumpsys", "activity", "activities")
        found = {name.replace(PACKAGE + "/" + PACKAGE + ".", PACKAGE + "/.")
                 for name in RESUMED.findall(data.decode("utf-8", "replace"))}
        return next(iter(found)) if len(found) == 1 else None

    def wait(self, activity, expected):
        deadline = time.monotonic() + 24
        while time.monotonic() < deadline:
            if self.current_activity() == activity:
                try:
                    self.adb.checked("shell", "uiautomator", "dump", self.path)
                    data = self.adb.checked("exec-out", "cat", self.path)
                    labels, buttons = hierarchy(data, self.screen)
                    if self.current_activity() == activity and labels == expected:
                        return buttons
                finally:
                    self.adb.checked("shell", "rm", "-f", self.path)
            time.sleep(0.35)
        raise ProbeError("expected-activity-or-labels-not-observed")

    def tap(self, buttons, label):
        if label not in buttons:
            raise ProbeError("expected-clickable-not-observed")
        x, y = buttons[label]
        self.adb.checked("shell", "input", "tap", str(x), str(y))

    def launch(self):
        output = self.adb.checked("shell", "am", "start", "-W", "-n", SETTINGS)
        if not re.search(rb"(?m)^Status: ok\s*$", output):
            raise ProbeError("explicit-launch-failed")


def run(args, report):
    pin(args.apk)
    adb = Adb(args.adb, args.serial)
    adb.attach()
    sdk = adb.checked("shell", "getprop", "ro.build.version.sdk").strip()
    if not re.fullmatch(rb"[0-9]{1,3}", sdk):
        raise ProbeError("invalid-android-sdk")
    size = adb.checked("shell", "wm", "size")
    sizes = re.findall(rb"(?m)^(?:Physical|Override) size: ([0-9]{1,5})x([0-9]{1,5})\s*$", size)
    if not sizes:
        raise ProbeError("invalid-display-metrics")
    screen = tuple(map(int, sizes[-1]))
    report.update(sdk=int(sdk), screen_px=list(screen))
    existing = adb.checked("shell", "pm", "list", "packages", PACKAGE)
    if f"package:{PACKAGE}".encode() in existing.splitlines():
        raise ProbeError("owned-package-already-installed-use-clean-target")
    # Recheck the exact input immediately before stock adb installs it.
    pin(args.apk)
    install = adb.checked("install", str(args.apk.resolve()), timeout=90)
    if b"Success" not in install.splitlines():
        raise ProbeError("owned-install-failed")
    ref = Reference(adb, screen)

    def observe(activity, labels):
        buttons = ref.wait(activity, labels)
        report["observed"].append({"activity": activity.split("/")[-1], "labels": labels})
        return buttons

    def settings(value):
        return observe(SETTINGS, ["Settings", str(value), "Increment", "Show summary"])

    ref.launch()
    for value in (0, 1):
        ref.tap(settings(value), "Increment")
    ref.tap(settings(2), "Show summary")
    observe(SUMMARY, ["Summary: 2"])
    adb.checked("shell", "input", "keyevent", "KEYCODE_BACK")
    ref.tap(settings(2), "Increment")
    ref.tap(settings(3), "Show summary")
    observe(SUMMARY, ["Summary: 3"])
    adb.checked("shell", "am", "force-stop", PACKAGE)
    ref.launch()
    settings(0)
    report["outcome"] = "passed"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adb", default="adb")
    parser.add_argument("--serial", default=os.environ.get("ANDROID_SERIAL"))
    parser.add_argument("--apk", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    report = {"outcome": "failed", "package": PACKAGE, "known_apk_sha256": SHA, "observed": []}
    try:
        output = args.out.open("x", encoding="utf-8")
    except OSError:
        return 1
    with output:
        try:
            run(args, report)
        except ProbeError as exc:
            report["reason"] = str(exc)
        finally:
            output.write(json.dumps(report, ensure_ascii=True) + "\n")
    return int(report["outcome"] != "passed")


if __name__ == "__main__":
    raise SystemExit(main())
