"""Long-lived Windows worker proof for callback -> attached Button click -> guest glyphs."""
import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

from oracle import CONTROL_OLD, SIGNED, UNSIGNED, inspect, mutate, require

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
RUNTIME = ROOT / "target/release/a64_runtime.exe"
CMD = "apk-binder-ui-verified"
PIPE = runpy.run_path(str(HERE.parent / "binder_activity_process" / "probe.py"))
Peer = PIPE["Session"]


def digest(path):
    with path.open("rb") as src:
        return hashlib.file_digest(src, "sha256").hexdigest()


@contextmanager
def launch(apk):
    require(apk.resolve(strict=True) == apk and apk.is_file(), "unresolved APK")
    require(apk in (SIGNED, UNSIGNED, CONTROL_OLD) or
            (apk.name == "tampered-click.apk" and apk.parent.parent == HERE),
            "only pinned fixtures or disposable invalid control are accepted")
    child = subprocess.Popen(
        [str(RUNTIME), CMD, str(apk)], cwd=ROOT, shell=False, close_fds=True,
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        creationflags=subprocess.CREATE_NO_WINDOW, bufsize=0,
    )
    peer = Peer(child)
    try:
        peer.start()
        yield peer
    finally:
        peer.cleanup()


def stderr(peer):
    return bytes(peer.diagnostic).decode("utf-8").strip()


def refused(apk, marker=None):
    with launch(apk) as peer:
        code = peer.finish(success=False, marker=marker)
        return {"exit_code": code, "stdout": [], "stderr": stderr(peer)}


def frame(peer, seq, text, callback, taps):
    peer.exact(f"FRAME {seq} text={text} callback={callback} taps={taps}")
    raw = peer.events[-1]["out"]
    observed = raw.split(" ")[2].removeprefix("text=")
    return str(text), observed, peer.child.pid, str(seq)


def boot(peer, callback):
    pid = peer.ready()
    item = frame(peer, "boot", 0, callback, 0)
    require(peer.sent == 0, "parent sent input before initial frame")
    return pid, item


def state(peer, seq, text, callback, taps):
    peer.line(f"STATE {seq}")
    return frame(peer, seq, text, callback, taps)


def hex_pcs(items):
    return ",".join(f"{pc:x}" for pc in items)


def click(peer, seq, callback, taps, oracle):
    peer.line(f"CLICK {seq}")
    item = frame(peer, seq, callback + taps, callback, taps)
    paths = oracle["pcs"]
    peer.exact(f"UITRACE {seq} click={hex_pcs(paths['click'])} render={hex_pcs(paths['render'])}")
    return item


def summary(peer, code, **extra):
    return {"pid": peer.child.pid, "exit_code": code, "transcript": peer.events, **extra}


def run(with_pixels):
    require(sys.platform == "win32", "Windows process acceptance only")
    require(RUNTIME.resolve(strict=True) == RUNTIME and RUNTIME.is_file(),
            "expected the project release executable")
    before = digest(RUNTIME)
    oracle, archive = inspect()
    callback, inc, zero = (oracle[k] for k in ("callback_result", "click_increment", "disconnected_value"))
    unsigned = refused(UNSIGNED, b"NoSigningBlock")
    old = refused(CONTROL_OLD, b"fixture")
    with tempfile.TemporaryDirectory(prefix="invalid-click-", dir=HERE) as directory:
        testcase = Path(directory) / "tampered-click.apk"
        mutation = mutate(archive, oracle, testcase)
        mutation.update(refused(testcase, b"signature verification: DigestMismatch"))

    images = {}
    pixel_proof = None
    with launch(SIGNED) as a, launch(SIGNED) as b:
        a_pid, first = boot(a, callback)
        b_pid, _ = boot(b, callback)
        require(a_pid != b_pid and a.child.poll() is None and b.child.poll() is None,
                "expected two distinct concurrently live Windows workers")
        one = click(a, 1, callback, inc, oracle)
        state(b, 1, 0, callback, 0)
        click(b, 2, callback, inc, oracle)
        two = click(a, 2, callback, 2 * inc, oracle)
        if with_pixels:
            from pixels import capture_observed

            images, pixel_proof = capture_observed((first, one, two))
            require(a.child.poll() is None and b.child.poll() is None,
                    "expected both real workers to stay live through host render")
        state(b, 3, callback + inc, callback, inc)
        a.exchange("DISCONNECT", "DISCONNECTED")
        state(a, 3, callback + 2 * inc, zero, 2 * inc)
        click(a, 4, zero, 3 * inc, oracle)
        a.exchange("RECONNECT", "RECONNECTED")
        state(a, 5, 3 * inc, callback, 3 * inc)
        click(a, 6, callback, 4 * inc, oracle)
        a.close_input()
        a_exit = a.finish(success=False, marker=b"unexpected EOF: missing QUIT")
        require(b.child.poll() is None, "A's EOF stopped B")
        click(b, 4, callback, 2 * inc, oracle)
        b_exit = b.quit()
        processes = [summary(a, a_exit, stderr=stderr(a)), summary(b, b_exit)]

    rejected = []
    for wrong in ("CLICK 1 foreign-view", "CLICK 2", "STATE 01", "CALL 1 1 wrong 35"):
        with launch(SIGNED) as peer:
            boot(peer, callback)
            peer.line(wrong)
            code = peer.finish(success=False)
            rejected.append(summary(peer, code, stderr=stderr(peer)))
    require(digest(RUNTIME) == before, "release executable changed while testing")
    return {
        "scope": "One signed owned APK, Windows modeled Activity/attached Button, service and callbacks. "
                 "Guest-reported label samples optionally copied through host GLES. Not Android OS "
                 "Binder, framework compositing, Android input delivery, Chrome or Roblox.",
        "completed_utc": datetime.now(timezone.utc).isoformat(),
        "release_sha256": before, "command": CMD, "oracle": oracle,
        "unsigned_before_ready": unsigned, "old_differently_signed_before_ready": old,
        "tampered_before_ready": mutation, "concurrent_workers": processes,
        "rejected_inputs": rejected, "offscreen_gles": pixel_proof, "all_launched_processes_reaped": True,
    }, images


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--save", action="store_true", help="save report and optional real GPU readback PNGs")
    p.add_argument("--no-pixels", action="store_true",
                   help="test subprocesses only; explicitly no pixel evidence")
    args = p.parse_args()
    report, images = run(not args.no_pixels)
    output = json.dumps(report, indent=2, ensure_ascii=True) + "\n"
    if args.save:
        for name, image in images.items():
            image.save(HERE / name)
        (HERE / "windows-proof.json").write_text(output, encoding="utf-8")
    print(output, end="")
