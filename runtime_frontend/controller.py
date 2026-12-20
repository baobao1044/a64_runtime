"""Small, read-only CLI adapter. Importing it never opens a window."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass

ROOT = Path(__file__).resolve().parents[1]
RUNTIME = ROOT / "target/release/a64_runtime.exe"
LABELS = tuple(ROOT / f"fixtures/arsc_label/label-{s}.apk" for s in ("A", "B"))
DEMOS = {
    ROOT / "fixtures/signed_ui_jni/ui-jni-42.apk":
        "6e5eabf622bf42030cb8ddcea7a927e4af2a8d35bd07b67bd00243877259ad2e",
    ROOT / "fixtures/signed_ui_jni/ui-jni-99.apk":
        "3a60b6e582a636fcc2829c044ea91fb74bb8cc5ff78a49c136be824a7275b556",
}
LIMIT = 32 * 1024
TIMEOUT = 15


class ActionError(Exception):
    """Human-readable failure, including cancellation."""


@dataclass(frozen=True)
class Result:
    kind: str
    value: str
    details: str


def _invoke(argv, cancel, timeout=TIMEOUT):
    """Cap *combined* output in memory while watching time and cancellation."""
    if cancel.is_set():
        raise ActionError("Cancelled.")
    output = bytearray()
    overflow = threading.Event()
    deadline = time.monotonic() + timeout
    proc = subprocess.Popen(
        argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, cwd=ROOT, shell=False, bufsize=0,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    def drain():
        with proc.stdout as pipe:
            while chunk := pipe.read(4096):
                room = LIMIT - len(output)
                output.extend(chunk[:room])
                if len(chunk) > room:
                    overflow.set()
                    return

    reader = threading.Thread(target=drain, daemon=True)
    reader.start()
    try:
        while True:
            if cancel.is_set():
                raise ActionError("Cancelled.")
            if overflow.is_set():
                raise ActionError("Stopped: runtime output exceeded 32 KiB.")
            if time.monotonic() >= deadline:
                raise ActionError("Stopped: runtime exceeded its time limit.")
            if proc.poll() is not None and not reader.is_alive():
                break
            time.sleep(.02)
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.wait()
        reader.join(1)
    message = output.decode("utf-8", errors="replace").rstrip("\r\n")
    if proc.returncode:
        if "usage: a64_runtime" in message and argv[1] == "apk-resource-label":
            raise ActionError("This build does not support apk-resource-label. Rebuild the updated Rust CLI in release mode.")
        raise ActionError(f"Runtime exit {proc.returncode}:\n{message or '(no diagnostic)'}")
    return message


def perform(mode: str, filename: str | Path, cancel: threading.Event) -> Result:
    if not filename:
        raise ActionError("Select a local APK first.")
    path = Path(filename).resolve()
    if not path.is_file():
        raise ActionError(f"APK not found: {path}")
    if path.suffix.lower() != ".apk":
        raise ActionError("Select a file with the .apk extension.")
    if not RUNTIME.is_file():
        raise ActionError(f"Release executable not found: {RUNTIME}")
    if mode == "inspect":
        raw = _invoke([RUNTIME, "apk-resource-label", path], cancel)
        parts = raw.split("\n", maxsplit=1)
        if len(parts) != 2 or not parts[0].startswith("resource_id=0x") or not parts[1].startswith("label="):
            raise ActionError(f"Unexpected inspector response:\n{raw}")
        return Result("APK label (inspection only)", parts[1][6:], raw)
    if mode != "demo":
        raise ActionError("Unknown action.")
    if path not in DEMOS:
        raise ActionError("Execution is limited to the two bundled signed JNI fixtures.")
    # Pass the same bytes that were checked, not the original path again.
    with path.open("rb") as stream:
        data = stream.read(65537)
    if len(data) > 65536 or hashlib.sha256(data).hexdigest() != DEMOS[path]:
        raise ActionError("Fixture digest mismatch. Execution refused.")
    with tempfile.TemporaryDirectory(prefix="a64-control-") as temp:
        apk = Path(temp) / "verified.apk"
        frame = Path(temp) / "frame.svg"
        apk.write_bytes(data)
        raw = _invoke([RUNTIME, "apk-ui-jni-verified", apk, frame], cancel)
        if not frame.is_file() or frame.stat().st_size > LIMIT:
            raise ActionError("The runtime did not produce a bounded output frame.")
        fields = ET.parse(frame).findall(".//{http://www.w3.org/2000/svg}text")
        if len(fields) != 2 or fields[-1].text is None:
            raise ActionError("The runtime frame did not contain the expected TextView.")
        return Result("Guest TextView (signed fixture)", fields[-1].text, raw)
