"""Run the true Windows frontend and positive JNI controls on exact public Wave54."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tkinter as tk

SOURCE = "cc5757580b562af9785b82ac7fd7a0374420b680"
TREE = "046da103d82e05b10a3110993b1843e125af9ede"
RUST = "+1.100.1-x86_64-pc-windows-msvc"
PIN = "0aaed041ef79486c8eb000faa1540dcb685ac2dc7012af878cbc4190ec415dd9"
JNI_PINS = {
    "fixtures/signed_jni_plt/jni-plt-42.apk": "661806d548c79f78466db7980d51d8bd515c66374eafa1e2cd47bdb347c05306",
    "fixtures/signed_jni_plt/jni-plt-99.apk": "a4580edfb9b15e0b128d1228b8e10de9f304964c5b6b0989682178a0eab1f97a",
    "fixtures/signed_click_arg_jni/click-arg-jni.apk":
        "318f5e14ea35953cf045f59ae73b65d2fbdab84e07b32d1da054cceff15f5f61",
}
EXPECTED_ADAPTER = [
    "settings_0", "settings_1", "settings_2", "summary_2", "back_settings_2",
    "stale_callback_rejected_locally", "settings_3", "summary_3", "cold_settings_0",
]


def rows(n):
    return ["Settings", str(n), "Increment", "Show summary"]


EXPECTED_TK = [
    rows(0), rows(1), rows(2), ["Summary: 2"], rows(2), rows(3), ["Summary: 3"], rows(0),
]


def check(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def git(cwd, *args):
    return subprocess.check_output(("git", "-C", str(cwd), *args), text=True,
                                   encoding="utf-8", timeout=30).strip()


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def require_source(runtime):
    check(git(runtime, "rev-parse", "HEAD") == SOURCE and git(runtime, "rev-parse", "HEAD^{tree}") == TREE
          and not git(runtime, "status", "--porcelain", "--untracked-files=no"),
          "not exact clean public Wave54")


def json_write(out, payload):
    with out.open("x", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
        f.write("\n")


def launch(runtime, *args, timeout=600, log=None):
    proc = subprocess.run(args, cwd=runtime, text=True, encoding="utf-8",
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)
    if log:
        log.write_text(proc.stdout, encoding="utf-8")
    if proc.returncode:
        print(proc.stdout, file=sys.stderr)
        raise RuntimeError(f"failed checked workflow command: exit {proc.returncode}")
    return proc.stdout


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--runtime", type=Path, required=True)
    p.add_argument("--apk", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    a = p.parse_args()
    runtime, apk, out = (item.resolve() for item in (a.runtime, a.apk, a.out))
    check(sys.platform == "win32" and sys.version_info[:3] == (3, 15, 3) and struct.calcsize("P") == 8,
          "expected the known x64 Python 3.15.3 Windows runner")
    check(runtime not in apk.parents and runtime not in out.parents,
          "proof output and original APK must stay outside the checked-out runtime")
    require_source(runtime)
    out.mkdir(parents=True, exist_ok=True)
    worker = runtime / "target" / "release" / "a64_runtime.exe"
    check(worker.is_file(), "expected the exact separate checkout's built worker")
    exe_sha = sha(worker)
    check(apk.stat().st_size == 10359 and sha(apk) == PIN
          and apk.with_name("SHA256SUMS").read_text(encoding="utf-8").strip() == f"{PIN}  settings-summary.apk",
          "exact original Settings artifact pin mismatch")
    root = tk.Tk()
    try:
        root.withdraw()
        root.update()
        check(not root.winfo_viewable(), "Tk version check unexpectedly visible")
        versions = {"tcl": root.tk.call("info", "patchlevel"), "tk": root.getvar("tk_patchLevel")}
    finally:
        root.destroy()

    transport = launch(runtime, sys.executable, "-B", "runtime_frontend/test_portable_input.py", "-v",
                       log=out / "frontend-adapter-unit.txt")
    adapter_path, tk_path = out / "frontend-adapter.json", out / "withdrawn-tk.json"
    launch(runtime, sys.executable, "-B", "-m", "runtime_frontend.probe_settings_input",
           "--runtime", str(worker), "--apk", str(apk), "--out", str(adapter_path))
    launch(runtime, sys.executable, "-B", "runtime_frontend/smoke_settings_input_widgets.py",
           "--apk", str(apk), "--out", str(tk_path))
    adapter = json.loads(adapter_path.read_text(encoding="utf-8"))
    tk_result = json.loads(tk_path.read_text(encoding="utf-8"))
    check(adapter["status"] == "PASS" and adapter["checks"] == EXPECTED_ADAPTER
          and adapter["apk_sha256_before"] == adapter["apk_sha256_after"] == PIN
          and adapter["visible_window"] is False and len(adapter["children"]) == 2
          and all(x["reaped"] and x["returncode"] == 0 for x in adapter["children"]),
          "real worker adapter sequence did not complete")
    check(tk_result["outcome"] == "passed" and tk_result["visible_window"] is False
          and tk_result["labels"] == EXPECTED_TK, "real withdrawn Tk did not complete the exact labels")

    check(all(sha(runtime / k) == v for k, v in JNI_PINS.items()), "original signed JNI fixture pin mismatch")
    jni = {}
    for target, test in [
        ("signed_jni_plt", "signed_d8_native_call_crosses_real_plt_into_packaged_provider"),
        ("signed_click_arg_jni", "same_signed_apk_and_provider_calculates_from_live_click_arguments"),
    ]:
        raw = launch(runtime, "cargo", RUST, "test", "--offline", "--locked", "--release",
                     "--test", target, test, "--", "--exact", log=out / f"{target}.txt")
        check("test result: ok. 1 passed; 0 failed" in raw, f"missing owned JNI test result: {test}")
        jni[target] = {"test": test, "passed": True}
    check(all(sha(runtime / k) == v for k, v in JNI_PINS.items())
          and sha(worker) == exe_sha and sha(apk) == PIN,
          "an immutable input changed while measuring")
    require_source(runtime)

    result = {"runtime": SOURCE, "source_tree": TREE, "runtime_exe_sha256": exe_sha,
              "apk_sha256": PIN, "apk_bytes": 10359, "apk_artifact": 17462832469, "apk_run": 50858470631,
              "python": sys.version.split()[0], "tk": versions, "adapter_checks": adapter["checks"],
              "tk_labels": tk_result["labels"], "visible_desktop": False, "android_device": False,
              "signed_jni_fixtures": JNI_PINS, "signed_jni_positive_only": jni,
              "adapter_units_passed": transport.rstrip().endswith("OK")}
    json_write(out / "windows-signed-proof.json", result)
    print("WAVE55_WINDOWS_SIGNED_PROOF " + json.dumps(result))


if __name__ == "__main__":
    main()
