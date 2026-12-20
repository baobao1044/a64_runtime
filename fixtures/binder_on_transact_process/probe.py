"""Windows black-box test of the onTransact trace and fixed owned APK trust gate."""
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

from oracle import INTERFACE_TRANSACTION, SIGNED, TOKEN, UNSIGNED, inspect_fixture, require, tamper_copy

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
RUNTIME = ROOT / "target/release/a64_runtime.exe"
TRACE = "apk-binder-activity-trace-verified"
NORMAL = "apk-binder-activity-verified"
# Import only process-pipe transport/expected-line logging. No reader, decoder,
# VM code, trace expectations or dispatch logic comes from the release runtime.
TRANSPORT = runpy.run_path(str(HERE.parent / "binder_activity_process" / "probe.py"))
Child = TRANSPORT["Session"]


def digest(path):
    with path.open("rb") as src:
        return hashlib.file_digest(src, "sha256").hexdigest()


@contextmanager
def launch(apk, mode=TRACE):
    require(apk.resolve(strict=True) == apk and apk.is_file(), "unresolved APK")
    require(apk in (SIGNED, UNSIGNED) or
            (apk.name == "tampered-unsigned-change.apk" and apk.parent.parent == HERE),
            "only the pinned fixtures and the intentionally invalid temporary copy are enabled")
    require(mode in (TRACE, NORMAL), "invalid probe mode")
    child = subprocess.Popen(
        [str(RUNTIME), mode, str(apk)], cwd=ROOT, shell=False, close_fds=True,
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        creationflags=subprocess.CREATE_NO_WINDOW, bufsize=0,
    )
    peer = Child(child)
    try:
        peer.start()
        yield peer
    finally:
        peer.cleanup()


def reason(peer):
    return bytes(peer.diagnostic).decode("utf-8").strip()


def refuse(apk, marker):
    with launch(apk) as peer:
        exit_code = peer.finish(success=False, marker=marker)
        # Parent leaves stdin open. No superseding QUIT or EOF can explain refusal.
        return {"exit_code": exit_code, "stdout": [], "stderr": reason(peer)}


def call(seq, n, code=1, token=TOKEN):
    return f"CALL {seq} {code} {token} {n}"


def result(seq, n, info):
    value = (n + info["mix_addend"] + 2**31) % 2**32 - 2**31
    return f"RESULT {seq} {value}"


def receipt(seq, info, path):
    pcs = info["paths"][path]["pcs"]
    return f"DEXTRACE {seq} steps={len(pcs)} pcs=" + ",".join(f"{pc:x}" for pc in pcs)


def summary(peer, exit_code, **extra):
    return {"pid": peer.child.pid, "exit_code": exit_code, "transcript": peer.events, **extra}


def run():
    require(sys.platform == "win32", "Windows process evidence only")
    require(RUNTIME.resolve(strict=True) == RUNTIME and RUNTIME.is_file(),
            "expected the local release executable")
    info, apk_bytes = inspect_fixture()
    exe_hash = digest(RUNTIME)
    unsigned = refuse(UNSIGNED, b"NoSigningBlock")
    with tempfile.TemporaryDirectory(prefix="invalid-test-", dir=HERE) as temp:
        mutant = Path(temp) / "tampered-unsigned-change.apk"
        control = tamper_copy(apk_bytes, info, mutant)
        control.update(refuse(mutant, b"signature verification: DigestMismatch"))
    with launch(SIGNED) as a, launch(SIGNED) as b:
        a_pid, b_pid = a.ready(), b.ready()
        require(a_pid != b_pid and a.child.poll() is None and b.child.poll() is None,
                "expected distinct concurrent Windows processes")
        a.line(call(1, 35))
        b.line(call(1, 92))
        for peer, n in ((b, 92), (a, 35)):
            peer.exact(result(1, n, info))
            peer.exact(receipt(1, info, "handled"))
        # Every rejection must be terminal *for that call only*. If a stray result
        # or trace is produced it will contaminate the next exact line or EOF.
        a.exchange(call(2, 35, token="-"), "REJECT 2 interface")
        a.exchange(call(3, 35, token="wrong.descriptor"), "REJECT 3 interface")
        b.exchange(call(2, 92, code=2), "REJECT 2 code")
        b.exchange(call(3, 92, code=INTERFACE_TRANSACTION), "REJECT 3 code")
        a.exchange("DESCRIBE 4", f"DESCRIPTOR 4 {TOKEN}")
        a.exact(receipt(4, info, "descriptor"))
        a.exchange("DISCONNECT", "DISCONNECTED")
        a.exchange(call(5, -8), "REJECT 5 disconnected")
        b.exchange(call(4, -2147483648), result(4, -2147483648, info))
        b.exact(receipt(4, info, "handled"))
        a.exchange("RECONNECT", "RECONNECTED")
        a.exchange(call(6, 2147483647), result(6, 2147483647, info))
        a.exact(receipt(6, info, "handled"))
        a.close_input()
        a_exit = a.finish(success=False, marker=b"unexpected EOF: missing QUIT")
        require(b.child.poll() is None, "A's pipe EOF stopped B")
        b_exit = b.quit()
        trace_sessions = [summary(a, a_exit, stderr=reason(a)), summary(b, b_exit)]
    # Unchanged output shape for ordinary clients: RESULT, then BYE, no DEXTRACE.
    with launch(SIGNED, NORMAL) as old:
        old.ready()
        old.exchange(call(1, -8), result(1, -8, info))
        old_exit = old.quit()
        legacy = summary(old, old_exit)
    with launch(SIGNED) as bad:
        bad.ready()
        bad.line(call(1, 2147483648))
        bad_exit = bad.finish(success=False, marker=b"invalid signed integer")
        malformed = summary(bad, bad_exit, stderr=reason(bad))
    require(digest(RUNTIME) == exe_hash, "release executable changed during measurement")
    return {
        "scope": "Owned APK on Windows. Actual CLI subprocess transcripts and runtime-reported "
                 "guest PCs checked against an independent pinned DEX oracle; not OS-level "
                 "instrumentation, Android kernel Binder, real framework callbacks, Chrome, or Roblox.",
        "completed_utc": datetime.now(timezone.utc).isoformat(),
        "trace_command": TRACE, "normal_command": NORMAL, "release_sha256": exe_hash,
        "oracle": info, "tampered_archive": control, "unsigned_archive": unsigned,
        "concurrent_trace_sessions": trace_sessions, "normal_session": legacy,
        "malformed_argument": malformed, "all_launched_processes_reaped": True,
    }


if __name__ == "__main__":
    if sys.argv[1:] not in ([], ["--save"]):
        raise SystemExit("usage: py -3 -B fixtures/binder_on_transact_process/probe.py [--save]")
    report = json.dumps(run(), indent=2, ensure_ascii=True) + "\n"
    if sys.argv[1:] == ["--save"]:
        (HERE / "windows-proof.json").write_text(report, encoding="utf-8")
    print(report, end="")
