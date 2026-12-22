"""Verify the unaltered re-downloaded ZIP, then exercise only that Windows build."""
import argparse
import json
import os
from pathlib import Path
import platform
import shutil
import sys
import tempfile

import pack_demo as pack

REPLAY_PACKAGER = "38c8b6ea3f738361b75504a7de44eefc272a3443"
REPLAY_RUN = 50943390691
REPLAY_ARTIFACT = 17497849385
REPLAY_SHA = "e92e54cdccae6e64a82aca9a2df5f5a13ca029270c159946e4f6936e7d731741"
REPLAY_BYTES = 1248442
FLOOR = (3, 10, 11)

EXPECTED_CHECKS = [
    "settings_0", "settings_1", "settings_2", "summary_2", "back_settings_2",
    "stale_callback_rejected_locally", "settings_3", "summary_3", "cold_settings_0",
]


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def verify_extracted(root, files):
    observed = {p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()}
    pack.require(observed == set(files), "extraction created unexpected files")
    for name, contents in files.items():
        actual = root / name
        pack.require(not actual.is_symlink() and actual.read_bytes() == contents,
                     f"extracted member does not match verified ZIP: {name}")


def verify(args):
    pack.require(platform.system() == "Windows" and platform.machine().upper() in ("AMD64", "X86_64"),
                 "verification requires a Windows x64 host")
    replay = args.wave24_python310
    if replay:
        pack.require(sys.version_info[:3] == FLOOR and args.sha256 == REPLAY_SHA,
                     "compatibility replay requires exact CPython 3.10.11 and verified Wave 24 ZIP SHA")
    source = args.source.resolve(strict=True)
    pack.source_check(source)
    received = list(args.download_dir.resolve(strict=True).iterdir())
    pack.require(len(received) == 1 and received[0].name in (pack.ZIPNAME, pack.ZIPNAME + ".zip"),
                 "download must contain only the exact CI ZIP")
    if replay:
        pack.require(received[0].stat().st_size == REPLAY_BYTES, "original Wave 24 ZIP byte count changed")
    files, manifest = pack.read_archive(received[0], args.sha256)
    pack.check_zip_against_source(files, source)
    artifact_commit = REPLAY_PACKAGER if replay else os.environ["GITHUB_SHA"]
    artifact_run = REPLAY_RUN if replay else int(os.environ["GITHUB_RUN_ID"])
    pack.require(manifest["packager_commit"] == artifact_commit, "package from a different CI commit")
    pack.require(manifest["ci_run"] == f"https://github.com/{pack.REPO}/actions/runs/{artifact_run}",
                 "package from a different CI run")
    pack.require(manifest["rust"]["host"] == pack.WTRIPLE and manifest["rust"]["release"] == pack.RUST,
                 "incorrect Rust provenance")
    pack.require(manifest["settings_apk"] == {
        "bundled": False, "bytes": pack.APKLEN, "sha256": pack.APKPIN, "artifact_id": pack.APKARTIFACT,
        "artifact_run": pack.APKRUN,
        "url": f"https://github.com/{pack.REPO}/actions/runs/{pack.APKRUN}/artifacts/{pack.APKARTIFACT}",
    }, "invalid separate APK provenance")
    pack.require(args.apk.is_file() and args.apk.stat().st_size == pack.APKLEN, "wrong original APK size")
    apk_bytes = args.apk.read_bytes()
    pack.require(pack.digest(apk_bytes) == pack.APKPIN, "wrong original APK hash")
    pack.require(args.apk.with_name("SHA256SUMS").read_text(encoding="utf-8").strip() ==
                 f"{pack.APKPIN}  settings-summary.apk", "original signed APK artifact manifest mismatch")

    with tempfile.TemporaryDirectory(prefix="A64 verify from clean path ", dir=os.environ["RUNNER_TEMP"]) as tmp:
        tmp = Path(tmp).resolve()
        extracted = tmp / "Extracted demo with spaces"
        other = tmp / "Unrelated current working dir"
        apk_folder = tmp / "Separate original signed APK"
        for folder in (extracted, other, apk_folder):
            folder.mkdir()
        for name, data in files.items():
            dest = extracted / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            with dest.open("xb") as f:
                f.write(data)
        verify_extracted(extracted, files)
        apk = apk_folder / "settings demo original.apk"
        apk.write_bytes(apk_bytes)
        exe = extracted / pack.EXE
        scan = pack.dependency_scan(exe, other)
        pack.require(scan == manifest["windows_import_libraries"], "extracted executable DLL imports changed")
        startup = pack.command([str(exe)], cwd=other, timeout=20).strip()
        pack.require(startup == "AArch64 countdown: interpreter=0; native Win64=0; budget 12 exact.",
                     "unexpected no-argument executable startup")
        # The replay must use the official setup action's exact interpreter,
        # not whatever a preinstalled py -3 launcher selects.
        launcher = None if replay else shutil.which("py")
        py = [launcher, "-3", "-B"] if launcher else [sys.executable, "-B"]
        environment = json.loads(pack.command(py + ["-c", (
            "import json, platform, struct, sys, tkinter as tk; "
            "root = tk.Tk(); root.withdraw(); root.update_idletasks(); "
            "data = {'python':platform.python_version(), 'bits':struct.calcsize('P')*8,"
            "'tk_patchlevel':root.tk.call('package','provide','Tk'),"
            "'tcl_patchlevel':root.tk.call('info','patchlevel'),"
            "'probe_visible':bool(root.winfo_viewable()),'version':list(sys.version_info[:3])}; "
            "root.destroy(); print(json.dumps(data))"
        )], cwd=other, timeout=20))
        pack.require(environment["bits"] == 64 and environment["version"][:2] >= [3, 10]
                     and environment["probe_visible"] is False,
                     "documented Python/Tk requirement was not met")
        if replay:
            pack.require(environment["version"] == list(FLOOR), "wrong Python actually ran the CLI and Tk probes")
            pack.require(any(name.lower() == "vcruntime140.dll" for name in scan),
                         "expected published executable CRT import")
        crt = {
            "vcruntime140_direct_import": any(name.lower() == "vcruntime140.dll" for name in scan),
            "vcruntime140_present_in_runner_system32":
                (Path(os.environ.get("SystemRoot", "C:/Windows")) / "System32/VCRUNTIME140.dll").is_file(),
            "dll_redistributed": False,
            "host_without_crt_tested": False,
        }
        help_text = pack.command(py + [str(extracted / "runtime_frontend/window.py"), "--help"], cwd=other, timeout=20)
        pack.require("--settings-apk" in help_text, "documented GUI launch command did not import")
        adapter_out = tmp / "adapter.json"
        pack.command(py + ["-m", "runtime_frontend.probe_settings_input", "--runtime", str(exe),
                           "--apk", str(apk), "--out", str(adapter_out)], cwd=extracted, timeout=100)
        adapter = read_json(adapter_out)
        pack.require(adapter["status"] == "PASS" and adapter["checks"] == EXPECTED_CHECKS and
                     adapter["visible_window"] is False and
                     adapter["apk_sha256_before"] == adapter["apk_sha256_after"] == pack.APKPIN and
                     len(adapter["children"]) == 2 and
                     all(c == {"graceful_requested": True, "returncode": 0, "reaped": True}
                         for c in adapter["children"]), "signed adapter flow did not complete normally")
        tk_out = tmp / "widgets.json"
        pack.command(py + [str(extracted / "runtime_frontend/smoke_settings_input_widgets.py"),
                           "--apk", str(apk), "--out", str(tk_out)], cwd=other, timeout=150)
        widgets = read_json(tk_out)
        def settings(n):
            return ["Settings", str(n), "Increment", "Show summary"]
        exact_labels = [settings(0), settings(1), settings(2), ["Summary: 2"],
                        settings(2), settings(3), ["Summary: 3"], settings(0)]
        pack.require(widgets == {"outcome": "passed", "visible_window": False, "labels": exact_labels},
                     "actual withdrawn Tk callbacks did not demonstrate the expected flow")
        pack.require(apk.stat().st_size == pack.APKLEN and pack.digest(apk.read_bytes()) == pack.APKPIN,
                     "separate APK changed")
        verify_extracted(extracted, files)
        evidence = {
            "source_commit": pack.SOURCE,
            "packager_commit": manifest["packager_commit"],
            "verification_commit": os.environ["GITHUB_SHA"],
            "zip_artifact_run": artifact_run,
            "zip_artifact_id": REPLAY_ARTIFACT if replay else None,
            "zip_sha256": args.sha256,
            "zip_bytes": received[0].stat().st_size,
            "member_checksums_passed": len(files),
            "exe_sha256": manifest["payload"][pack.EXE]["sha256"],
            "windows_import_libraries": scan,
            "rust": manifest["rust"],
            "actual_python_tk": environment,
            "launcher": "explicit CPython 3.10.11 x64" if replay else ("py -3" if launcher else "installed python"),
            "minimum_compatibility_replay": replay,
            "windows_crt": crt,
            "exact_download_reverified": True,
            "extracted_paths_with_spaces": True,
            "exe_and_tk_launched_from_unrelated_cwd": True,
            "startup": startup,
            "apk_bundled": False,
            "apk_sha256": pack.APKPIN,
            "adapter": adapter,
            "withdrawn_tk": widgets,
            "visible_desktop_observed": False,
            "android_tested": False,
        }
        print("WINDOWS_DEMO_VERIFIED " + json.dumps(evidence, sort_keys=True))
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
            f.write("## Verified exact Windows x64 demo ZIP\n\n")
            f.write(f"- {pack.ZIPNAME} SHA-256: {args.sha256}\n")
            f.write(f"- Source: {pack.SOURCE}, {len(files)} checksum-verified ZIP members.\n")
            f.write(f"- Python {environment['python']} x64, Tcl {environment['tcl_patchlevel']}, Tk {environment['tk_patchlevel']}.\n")
            if replay:
                f.write("- Exact Wave 24 package, not rebuilt. Earlier verification used Python 3.15.3 x64.\n")
                f.write("- CPython 3.10 is end-of-life; this is a compatibility replay, not an installation recommendation.\n")
            f.write("- CLI and actual withdrawn Tk exercised from another directory, with spaces in extracted paths.\n")
            f.write("- Settings 0 → 1 → 2 → Summary: 2 → Back to 2 → 3 → Summary: 3 → cold 0.\n")
            f.write("- Original APK required separately; no visible desktop or Android device was tested.\n")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--source", type=Path, required=True)
    p.add_argument("--download-dir", type=Path, required=True)
    p.add_argument("--sha256", required=True)
    p.add_argument("--apk", type=Path, required=True)
    p.add_argument("--wave24-python310", action="store_true",
                   help="replay only the exact published Wave 24 ZIP with CPython 3.10.11")
    verify(p.parse_args())


if __name__ == "__main__":
    try:
        main()
    except ValueError as e:
        sys.exit(str(e))
