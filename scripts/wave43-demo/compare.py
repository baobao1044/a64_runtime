"""Verify two immutable Windows demo downloads and measure matched adapter runs."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import statistics
import struct
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
REPO = "baobao1044/a64_runtime"
APK_SHA = "0aaed041ef79486c8eb000faa1540dcb685ac2dc7012af878cbc4190ec415dd9"
APK_META = {"id": 17462832469, "run": 50858470631, "bytes": 10359, "sha256": APK_SHA}
RECEIPTS = {
    "wave24": {
        "source": "f2d132d315034b1065d145135126adac650500cf",
        "packager": "38c8b6ea3f738361b75504a7de44eefc272a3443",
        "id": 17497849385, "run": 50943390691, "bytes": 1248442,
        "sha256": "e92e54cdccae6e64a82aca9a2df5f5a13ca029270c159946e4f6936e7d731741",
    },
    "wave39": {
        "source": "855f1635e6dfe4f0f1d2b6f3bde434d68b85e232",
        "packager": "ea439c380d0c26ea75ba6545cd5ffa73a51b7c0d",
        "id": 17509432944, "run": 50969458599, "bytes": 1271727,
        "sha256": "efa3c3264e27dcf3dcaa54956aa80e0aabb131022a47628a4fdce9cf3bc4fb1f",
    },
}
METRICS = ("launch_to_settings_0", "show_to_summary_2", "back_to_retained_settings_2")
EXACT_LABELS = [
    ["Settings", "0", "Increment", "Show summary"],
    ["Settings", "1", "Increment", "Show summary"],
    ["Settings", "2", "Increment", "Show summary"], ["Summary: 2"],
    ["Settings", "2", "Increment", "Show summary"],
    ["Settings", "3", "Increment", "Show summary"], ["Summary: 3"],
    ["Settings", "0", "Increment", "Show summary"],
]


class ValidationFailure(Exception):
    pass


def require(ok, why):
    if not ok:
        raise ValidationFailure(why)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def git(cwd, *args):
    return subprocess.check_output(("git", "-C", str(cwd), *args), timeout=20)


def first_file(download, names):
    received = list(download.iterdir())
    require(len(received) == 1 and received[0].is_file() and not received[0].is_symlink()
            and received[0].name in names, "expected only the exact raw ZIP download")
    return received[0]


def validate_download(role, checkout, download):
    pin = RECEIPTS[role]
    require(git(checkout, "rev-parse", "HEAD").decode().strip() == pin["packager"],
            f"{role} verifier is not the exact released packager")
    path = checkout / "packaging" / "windows_demo" / "pack_demo.py"
    normalized = path.read_bytes().replace(b"\r\n", b"\n")
    require(normalized == git(checkout, "show", "HEAD:packaging/windows_demo/pack_demo.py"),
            "verifier bytes differ from source")
    spec = importlib.util.spec_from_file_location(f"{role}_packager", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    archive = first_file(download, (module.ZIPNAME, module.ZIPNAME + ".zip"))
    require(archive.stat().st_size == pin["bytes"], "unexpected raw ZIP length")
    files, manifest = module.read_archive(archive, pin["sha256"])
    require(manifest["source_commit"] == pin["source"]
            and manifest["packager_commit"] == pin["packager"]
            and manifest["ci_run"] == f"https://github.com/{REPO}/actions/runs/{pin['run']}",
            "artifact provenance mismatch")
    require(files["START-HERE.txt"] == git(checkout, "show", "HEAD:packaging/windows_demo/START-HERE.txt"),
            "bundle instructions differ from exact packager")
    require(manifest["settings_apk"] == {
        "bundled": False, "bytes": APK_META["bytes"], "sha256": APK_SHA,
        "artifact_id": APK_META["id"], "artifact_run": APK_META["run"],
        "url": f"https://github.com/{REPO}/actions/runs/{APK_META['run']}/artifacts/{APK_META['id']}",
    }, "separate APK provenance not verified")
    require(manifest["rust"]["release"] == "1.100.1"
            and manifest["rust"]["host"] == "x86_64-pc-windows-msvc", "different MSVC toolchain")
    return files, manifest


def verify_extracted(root, files):
    require({p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()} == set(files),
            "extraction or run produced unexpected members")
    require(all(not (root / name).is_symlink() and (root / name).read_bytes() == data
                for name, data in files.items()), "an extracted member changed")


def adapter(root, apk, cwd, label):
    proc = subprocess.run([sys.executable, "-I", "-B", str(HERE / "sample.py"),
                           "--root", str(root), "--apk", str(apk)],
                          cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True, timeout=70)
    require(proc.returncode == 0 and not proc.stderr, f"{label}: adapter sample failed")
    result = json.loads(proc.stdout)
    require(result.get("settings_flow_passed") is True and result.get("stale_without_send") is True
            and result.get("cold_zero") is True
            and result.get("children") == [{"graceful_requested": True, "returncode": 0, "reaped": True}] * 2
            and set(result.get("ns", ())) == set(METRICS)
            and all(type(n) is int and 0 < n < 30_000_000_000 for n in result["ns"].values()),
            f"{label}: invalid sanitized adapter receipt")
    return result


def tkinter_companion(root, apk, cwd, out, label):
    probe = root / "runtime_frontend" / "smoke_settings_input_widgets.py"
    # Python script directory must stay importable for the packaged Tk probe.
    proc = subprocess.run([sys.executable, "-B", str(probe), "--apk", str(apk),
                           "--out", str(out)], cwd=cwd, stdin=subprocess.DEVNULL,
                          capture_output=True, timeout=130)
    require(proc.returncode == 0 and not proc.stderr, f"{label}: withdrawn Tk smoke failed")
    result = json.loads(out.read_text(encoding="utf-8"))
    require(result == {"outcome": "passed", "visible_window": False, "labels": EXACT_LABELS},
            f"{label}: withdrawn Tk did not acknowledge the genuine signed flow")
    return result


def describe(values, multiplier):
    middle = statistics.median(values)
    return {k: round(v * multiplier, 6) for k, v in {
        "median": middle, "mad": statistics.median(abs(n - middle) for n in values),
        "min": min(values), "max": max(values),
    }.items()}


def stats(pairs):
    rows = {}
    for key in METRICS:
        a, b = ([p["results"][role]["ns"][key] for p in pairs] for role in RECEIPTS)
        delta = [y - x for x, y in zip(a, b)]
        rows[key] = {
            "wave24_ms": describe(a, 1e-6), "wave39_ms": describe(b, 1e-6),
            "paired_delta_ms": describe(delta, 1e-6),
            "paired_delta_percent": describe([100 * (y / x - 1) for x, y in zip(a, b)], 1),
            "wave24_first_delta_ms": describe(delta[::2], 1e-6),
            "wave39_first_delta_ms": describe(delta[1::2], 1e-6),
            "wave39_slower_pairs": sum(v > 0 for v in delta),
        }
    return rows


def platform_details():
    require(platform.system() == "Windows" and struct.calcsize("P") == 8
            and platform.machine().upper() in ("AMD64", "X86_64")
            and platform.python_version() == "3.15.3", "unexpected timing platform")
    import tkinter as tk
    root = tk.Tk()
    root.withdraw()
    try:
        root.update_idletasks()
        require(not root.winfo_viewable(), "Tk must remain hidden")
        clock = time.get_clock_info("perf_counter")
        return {"os": "Windows x64", "python": platform.python_version(),
                "tk": str(root.tk.call("package", "provide", "Tk")),
                "tcl": str(root.tk.call("info", "patchlevel")),
                "perf_counter_resolution_seconds": clock.resolution,
                "runner_image_version": os.environ.get("ImageVersion", "unknown")}
    finally:
        root.destroy()


def run(args):
    host = platform_details()
    received = {role: validate_download(role, getattr(args, role + "_packager").resolve(),
                                        getattr(args, role + "_download").resolve())
                for role in RECEIPTS}
    apk_bytes = args.apk.read_bytes()
    require(len(apk_bytes) == APK_META["bytes"] and digest(apk_bytes) == APK_SHA
            and args.apk.with_name("SHA256SUMS").read_text(encoding="utf-8").strip()
            == f"{APK_SHA}  settings-summary.apk", "original APK pin or receipt failed")
    files24, m24 = received["wave24"]
    files39, m39 = received["wave39"]
    names = sorted(name for name in files24 if name.startswith("runtime_frontend/"))
    require(len(names) == 6
            and names == sorted(name for name in files39 if name.startswith("runtime_frontend/"))
            and all(files24[name] == files39[name] for name in names),
            "downloaded adapter/Tk member bytes are not identical")
    require(m24["rust"] == m39["rust"], "Rust manifest versions differ")
    with tempfile.TemporaryDirectory(prefix="A64 existing demo comparison ", dir=os.environ.get("RUNNER_TEMP")) as temp:
        temp = Path(temp).resolve()
        cwd = temp / "Unrelated working directory"
        cwd.mkdir()
        apk = temp / "Separate unchanged Settings APK.apk"
        apk.write_bytes(apk_bytes)
        roots, receipts = {}, {}
        for role, (files, manifest) in received.items():
            root = temp / f"Extracted {role} demo"
            for name, raw in files.items():
                member = root / name
                member.parent.mkdir(parents=True, exist_ok=True)
                with member.open("xb") as stream:
                    stream.write(raw)
            verify_extracted(root, files)
            roots[role] = root
            receipts[role] = dict(RECEIPTS[role], member_count=len(files),
                                  exe_sha256=digest(files["target/release/a64_runtime.exe"]),
                                  rust=manifest["rust"])
        # Bring both binaries and their frontend imports into the same cache regime.
        tk = {role: tkinter_companion(roots[role], apk, cwd, temp / (role + "-tk.json"), role)
              for role in RECEIPTS}
        for order in (list(RECEIPTS), list(reversed(RECEIPTS))):
            for role in order:
                adapter(roots[role], apk, cwd, role + " warm-up")
        pairs = []
        for i in range(args.pairs):
            order = list(RECEIPTS) if i % 2 == 0 else list(reversed(RECEIPTS))
            values = {role: adapter(roots[role], apk, cwd, f"pair {i + 1} {role}") for role in order}
            pairs.append({"order": order, "results": values})
        require(apk.read_bytes() == apk_bytes and args.apk.read_bytes() == apk_bytes, "APK changed")
        for role, (files, _) in received.items():
            verify_extracted(roots[role], files)
    return {"n_pairs": len(pairs), "environment": host, "apk": APK_META, "bundles": receipts,
            "binaries_rebuilt": False, "visible_desktop": False, "android_os_observed": False,
            "six_frontend_members_byte_identical": True, "untimed_withdrawn_tk": tk,
            "timing_scope": "fresh worker process with warmed files; adapter, not Tk/assets download",
            "raw_pairs": pairs, "metrics": stats(pairs)}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for role in RECEIPTS:
        p.add_argument(f"--{role}-packager", type=Path, required=True)
        p.add_argument(f"--{role}-download", type=Path, required=True)
    p.add_argument("--apk", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--pairs", type=int, choices=(4, 8, 12), default=12)
    a = p.parse_args()
    report = run(a)
    a.out.parent.mkdir(parents=True, exist_ok=True)
    with a.out.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2)
        stream.write("\n")
    print(json.dumps({"n_pairs": report["n_pairs"], "environment": report["environment"],
                      "metrics": report["metrics"]}))


if __name__ == "__main__":
    try:
        main()
    except ValidationFailure as error:
        # Custom assertions use only public stage names, never worker text.
        raise SystemExit(str(error)) from None
    except Exception as error:
        raise SystemExit(f"comparison could not complete: {type(error).__name__}") from None
