"""Compare two untouched Release executables on one x64 Windows job."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import struct
import subprocess
import sys
import tempfile
from unittest.mock import patch

RUNTIME = "53591696a40c588cbf7dddcb3b4fafc377e5f5a1"
TREE = "649f0d84624095ad441908095e2e9f4aa8582bd2"
PIN = "+1.100.1-x86_64-pc-windows-msvc"
APK_PIN = "0aaed041ef79486c8eb000faa1540dcb685ac2dc7012af878cbc4190ec415dd9"
DRIVER = Path(__file__).resolve().parents[1]
PE = runpy.run_path(str(Path(__file__).with_name("wave70-pe-observe.py")))
EXPECTED = ["settings_0", "settings_1", "settings_2", "summary_2", "back_settings_2",
            "stale_callback_rejected_locally", "settings_3", "summary_3", "cold_settings_0"]


def check(ok, why):
    if not ok:
        raise RuntimeError(why)


def git(cwd, *args):
    return subprocess.check_output(("git", "-C", str(cwd), *args), text=True, timeout=30).strip()


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def source(root):
    check(git(root, "rev-parse", "HEAD") == RUNTIME and git(root, "rev-parse", "HEAD^{tree}") == TREE
          and not git(root, "status", "--porcelain", "--untracked-files=no"),
          "expected a separate clean exact Wave68 checkout")


def report(path, obj):
    path.write_text(json.dumps(obj, indent=2) + "\n", encoding="utf-8")


def build(root, label, out, opted):
    target = root / ("target-wave70-opt" if opted else "target")
    check(not target.exists(), "build target must be fresh and independent")
    args = ["cargo", PIN, "build", "--offline", "--locked", "--release", "--bin", "a64_runtime"]
    env = dict(os.environ, CARGO_TERM_COLOR="never")
    if opted:
        mappings = {}
        for local, origin in ((root, "/owned/source"), (target, "/owned/source/target")):
            for spelling in (str(local), local.as_posix()):
                mappings[spelling] = origin
        opt = [f"--remap-path-prefix={p}={dest}" for p, dest in mappings.items()]
        opt += ["-Clink-arg=/PDBALTPATH:a64_runtime.pdb"]
        env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(opt)
        args += ["--target-dir", str(target)]
    else:
        metadata = subprocess.check_output(("cargo", PIN, "metadata", "--format-version", "1",
                                            "--offline", "--locked", "--no-deps"),
                                           cwd=root, env=env, text=True, timeout=45)
        check(Path(json.loads(metadata)["target_directory"]).resolve() == target,
              "Cargo silently redirected the ordinary target directory")
    p = subprocess.run(args, cwd=root, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       text=True, encoding="utf-8", timeout=500)
    clean = p.stdout
    for parent, replacement in ((root, f"<runtime-{label}>"), (Path(os.environ["GITHUB_WORKSPACE"]), "<job>"),
                                (Path(os.environ["RUNNER_TEMP"]), "<job-temp>")):
        for spelling in {str(parent), parent.as_posix()}:
            clean = re.sub(re.escape(spelling), replacement, clean, flags=re.I)
    (out / ("compile-" + label + ("-opt" if opted else "") + ".txt")).write_text(clean, encoding="utf-8")
    if p.returncode:
        raise RuntimeError(f"owned {'opted' if opted else 'normal'} build {label} exit {p.returncode}")
    source(root)
    exe = target / "release/a64_runtime.exe"
    check(exe.is_file() and exe.stat().st_size <= PE["MAX_IMAGE"], "unexpected build output")
    raw = exe.read_bytes()
    metadata, regions = PE["read_pe"](raw, root)
    return exe, raw, metadata, regions


def same_pair(a, b):
    return {"A": a[2], "B": b[2], "comparison": PE["compare"](a[1], a[2], a[3], b[1], b[2], b[3])}


def loaded_modules(process, exe):
    command = (f'$ErrorActionPreference="Stop"; $p=Get-Process -Id {int(process.pid)}; '
               '[ordered]@{image=$p.MainModule.FileName; modules=@($p.Modules | '
               'ForEach-Object {$_.ModuleName})} | ConvertTo-Json -Compress')
    p = subprocess.run(("pwsh", "-NoProfile", "-NonInteractive", "-Command", command),
                       capture_output=True, text=True, timeout=12)
    if p.returncode:
        return {"observed": False, "reason": "standard process API returned nonzero"}
    data = json.loads(p.stdout)
    check(os.path.normcase(os.path.realpath(data["image"])) == os.path.normcase(os.path.realpath(exe)),
          "live process image did not match the exact own executable")
    modules = sorted(set(n.lower() for n in data["modules"]))
    check(1 <= len(modules) <= 200 and all(re.fullmatch(r"[a-z0-9_.+-]{1,120}", n) for n in modules),
          "unexpected loaded module name/count")
    return {"observed": True, "image_matches": True, "module_basenames": modules}


def smoke(exe, root, apk, label, out):
    from importlib import import_module

    sys.path.insert(0, str(root))
    probe = import_module("runtime_frontend.probe_settings_input")
    adapter = import_module("runtime_frontend.portable_input")
    check(Path(probe.__file__).resolve().is_relative_to(root)
          and Path(adapter.__file__).resolve().is_relative_to(root), "unexpected signed adapter source")
    initial = digest(exe)
    data = {"status": "FAIL", "mode": "headless Windows worker protocol", "visible_window": False,
            "fixture_artifact": 17462832469, "fixture_run": 50858470631, "build_variant": label,
            "executable_sha256": initial, "checks": [], "children": [], "loaded_module_snapshots": []}
    seen = []
    launch, boot = subprocess.Popen, adapter.Pipe.boot
    with tempfile.TemporaryDirectory(prefix="unrelated owned Settings work ", dir=os.environ["RUNNER_TEMP"]) as tmp:
        workspace = Path(tmp).resolve()
        check(" " in workspace.name and not workspace.is_relative_to(root) and not list(workspace.iterdir()),
              "worker must start from a fresh unrelated spaced CWD")

        def checked_launch(argv, *position, **kwargs):
            if len(argv) > 1 and argv[1] == "apk-portable-input-verified":
                check(Path(argv[0]).resolve() == exe and Path(kwargs["cwd"]).resolve() == workspace,
                      "worker launch did not use the selected executable and unrelated CWD")
                seen.append(True)
            return launch(argv, *position, **kwargs)

        def observed_boot(pipe):
            frame = boot(pipe)
            data["loaded_module_snapshots"].append(loaded_modules(pipe.process, exe))
            return frame

        # Test-only observe/override the launch CWD, not the shipped worker or
        # client logic. Both booted children are exercised and normally reaped.
        try:
            with patch.object(adapter, "ROOT", workspace), patch.object(adapter.Pipe, "boot", observed_boot), \
                    patch.object(subprocess, "Popen", checked_launch):
                probe.probe(exe, apk, data)
            check(seen == [True, True] and data["checks"] == EXPECTED and len(data["children"]) == 2
                  and all(c["reaped"] and c["returncode"] == 0 for c in data["children"])
                  and digest(exe) == initial and data["apk_sha256_before"] == data["apk_sha256_after"] == APK_PIN,
                  "original signed Settings smoke differs")
            data.update(status="PASS", worker_cwd_verified_unrelated_and_spaced=True)
        finally:
            report(out / "signed-settings-smoke.json", data)
    check(data["status"] == "PASS", "original signed Settings was not observed")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for k in ("a", "b", "apk", "out", "msvc"):
        ap.add_argument("--" + k, type=Path, required=True)
    inp = ap.parse_args()
    a, b, apk, out, msvc = (getattr(inp, k).resolve() for k in ("a", "b", "apk", "out", "msvc"))
    check(sys.platform == "win32" and struct.calcsize("P") == 8 and a.name != b.name
          and not a.is_relative_to(b) and not b.is_relative_to(a)
          and not any(p.is_relative_to(x) for x in (a, b) for p in (apk, out)),
          "expected independent x64 Windows checkout and external fixture paths")
    check(git(DRIVER, "merge-base", RUNTIME, "HEAD") == RUNTIME
          and not git(DRIVER, "diff", "--name-only", RUNTIME, "HEAD", "--", "src", "tests",
                      "fixtures", "runtime_frontend", "Cargo.toml", "Cargo.lock"),
          "expected only branch-local driver/docs changes")
    for root in (a, b):
        source(root)
    tool = json.loads(msvc.read_text(encoding="utf-8-sig"))
    rust = subprocess.check_output(("rustc", PIN, "-Vv"), text=True, timeout=30).strip()
    link = shutil.which("link.exe")
    check("host: x86_64-pc-windows-msvc" in rust and tool["target"] == tool["host"] == "x64"
          and link is not None and digest(Path(link)) == tool["link_sha256"], "wrong installed build tool")
    overrides = ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_BUILD_RUSTFLAGS", "CARGO_TARGET_DIR",
                 "CARGO_BUILD_TARGET_DIR", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER",
                 "CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS", "CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER",
                 "LINK", "_LINK_")
    check(not any(os.environ.get(x) for x in overrides), "unexpected compiler/linker overrides")
    check(apk.stat().st_size == 10359 and digest(apk) == APK_PIN
          and digest(a / "Cargo.lock") == digest(b / "Cargo.lock"), "fixture or locked dependencies differ")
    out.mkdir(parents=True, exist_ok=True)
    facts = {"runtime": RUNTIME, "tree": TREE, "driver": git(DRIVER, "rev-parse", "HEAD"),
             "same_host": True, "rustc": rust, "msvc": tool, "raw_lock_sha256": digest(a / "Cargo.lock"),
             "checkouts": {"A": a.name, "B": b.name}, "build_lock": "offline locked",
             "binary_released_or_copied": False}
    normal_a, normal_b = build(a, "A", out, False), build(b, "B", out, False)
    normal = facts["normal"] = same_pair(normal_a, normal_b)
    report(out / "reproducibility.json", facts)
    sample, label = normal_a[0], "normal-A"
    if not normal["comparison"]["exact_bytes_equal"]:
        try:
            opt_a, opt_b = build(a, "A", out, True), build(b, "B", out, True)
            opt = same_pair(opt_a, opt_b)
            opt.update(outcome="measured", flags=["rustc --remap-path-prefix=<source,target>=/owned/...",
                                                   "link.exe /PDBALTPATH:a64_runtime.pdb"])
            if opt["comparison"]["exact_bytes_equal"]:
                sample, label = opt_a[0], "opted-A"
            facts["opted"] = opt
        except (RuntimeError, ValueError, subprocess.TimeoutExpired) as error:
            facts["opted"] = {"outcome": "not-qualified", "reason": type(error).__name__}
    else:
        facts["opted"] = {"outcome": "not-run-normal-already-matched"}
    facts["smoke_variant"] = label
    report(out / "reproducibility.json", facts)
    smoke(sample, a, apk, label, out)
    for root in (a, b):
        source(root)
    check(digest(normal_a[0]) == normal_a[2]["sha256"] and digest(normal_b[0]) == normal_b[2]["sha256"],
          "an ordinary executable changed after first measurement")
    print("WAVE70 " + json.dumps({"normal": normal["comparison"],
          "opted": facts["opted"].get("comparison", facts["opted"]["outcome"]), "smoke": label}))


if __name__ == "__main__":
    main()
