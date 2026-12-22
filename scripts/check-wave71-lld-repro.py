"""Verify exactly one optional bundled LLVM COFF reproducibility recipe."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import re
import runpy
import struct
import subprocess
import sys
from unittest.mock import patch

DRIVER = Path(__file__).resolve().parents[1]
OLD = runpy.run_path(str(Path(__file__).with_name("check-wave70-windows-repro.py")))
DRIVER_BASE = "c76f5223e7247e1b9f1548b5fbdd31489591f9e0"
RUNTIME, TREE, PIN, APK_PIN = (OLD[key] for key in ("RUNTIME", "TREE", "PIN", "APK_PIN"))
TRIPLE = "x86_64-pc-windows-msvc"
REF_PINS = {
    "reproducibility.json": "db3b8ce45cec091d4a1f27a09abe9cdcf80793dac15ff8e62d13c6955b40ed9e",
    "signed-settings-smoke.json": "064d4fe0897a87588a805b62b7cc97b2d3c3d952bf9471ef051171cec213a654",
}
git, check, digest, report, source = (OLD[key] for key in ("git", "check", "digest", "report", "source"))


def pinned_coff():
    rust = subprocess.check_output(("rustc", PIN, "-Vv"), text=True, timeout=30).strip()
    check("host: " + TRIPLE in rust.splitlines(), "unexpected pinned Rust toolchain")
    sysroot = Path(subprocess.check_output(("rustc", PIN, "--print", "sysroot"),
                                          text=True, timeout=30).strip()).resolve()
    linker = (sysroot / "lib/rustlib" / TRIPLE / "bin/rust-lld.exe").resolve()
    if not linker.is_relative_to(sysroot) or not linker.is_file():
        return None, {"rustc": rust, "coff_preflight_ok": False, "reason": "pinned bundled rust-lld.exe missing"}
    run = lambda option: subprocess.run((str(linker), "-flavor", "link", option), text=True,
                                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30)
    cpu_help = run("/?")
    version = run("--version")
    lines = [s.strip() for s in cpu_help.stdout.splitlines()
             if re.match(r"\s*/(?:brepro|pdbaltpath)(?::|\s)", s, flags=re.I)]
    verified = cpu_help.returncode == 0 and all(any(l.lower().startswith(opt) for l in lines)
                                               for opt in ("/brepro", "/pdbaltpath"))
    return linker, {"rustc": rust, "bundled_coff_linker": "rust-lld.exe -flavor link",
                    "lld_sha256": digest(linker), "coff_help_exit": cpu_help.returncode,
                    "coff_help_flags": lines, "coff_preflight_ok": verified,
                    "version": version.stdout.strip()[:250] if version.returncode == 0 else None,
                    "version_exit": version.returncode}


def optional_build(root, label, path, linker):
    target = root / "target"
    source(root)
    prefixes = {}
    for local, mapped in ((root, "/owned/source"), (target, "/owned/source/target")):
        for spelling in (str(local), local.as_posix()):
            prefixes[spelling] = mapped
    flags = [f"-Clinker={linker}", "-Clinker-flavor=lld-link", "-Clink-arg=/Brepro",
             "-Clink-arg=/PDBALTPATH:a64_runtime.pdb"]
    flags += [f"--remap-path-prefix={local}={mapped}" for local, mapped in prefixes.items()]
    with patch.dict(os.environ, CARGO_ENCODED_RUSTFLAGS="\x1f".join(flags)):
        # The reused ordinary target-directory helper does not inject its own
        # Wave70 path flags. The only opt-in flags are the list above.
        return OLD["build"](root, label, path, False)


def modules(receipt):
    ready = [set(x["module_basenames"]) for x in receipt["loaded_module_snapshots"]
             if x["observed"] and x["image_matches"]]
    return {"live_snapshots": len(ready), "stable_basenames": sorted(set.intersection(*ready)) if ready else [],
            "all_observed_basenames": sorted(set.union(*ready)) if ready else []}


def module_compare(old, new):
    current, previous = set(new["stable_basenames"]), set(old["stable_basenames"])
    return {"old_observed": old["live_snapshots"], "new_observed": new["live_snapshots"],
            "same_stable_basenames": current == previous and old["live_snapshots"] == new["live_snapshots"] == 2,
            "new_only_stable": sorted(current - previous), "old_only_stable": sorted(previous - current)}


def compare_reference(now, old):
    a, b = now["static_import_dlls_and_counts"], old["static_import_dlls_and_counts"]
    return {"normal_msvc_reference_same_release_source": True, "current_and_old_same_runner_instance": False,
            "same_normalized_dlls": set(a) == set(b), "identical_counts_by_dll": a == b,
            "added_dlls": sorted(set(a) - set(b)), "removed_dlls": sorted(set(b) - set(a)),
            "count_changes_common_dlls": {k: [b[k], a[k]] for k in sorted(set(a) & set(b)) if a[k] != b[k]},
            "delay_imports_identical": now["delay_import_dlls"] == old["delay_import_dlls"]}


def run_smoke(exe, root, apk, label, folder):
    folder.mkdir()
    p = subprocess.run((sys.executable, "-B", __file__, "smoke", "--runtime", str(root), "--exe", str(exe),
                        "--apk", str(apk), "--variant", label, "--out", str(folder)), timeout=90)
    result = json.loads((folder / "signed-settings-smoke.json").read_text(encoding="utf-8"))
    check(p.returncode == 0 and result["status"] == "PASS"
          and result["worker_cwd_verified_unrelated_and_spaced"], "signed Settings smoke did not qualify")
    return result


def measure(args):
    a, b, apk, out, msvc, ref = (getattr(args, k).resolve() for k in ("a", "b", "apk", "out", "msvc", "reference"))
    check(platform.system() == "Windows" and struct.calcsize("P") == 8 and a.name != b.name
          and not a.is_relative_to(b) and not b.is_relative_to(a)
          and not any(p.is_relative_to(x) for x in (a, b) for p in (apk, out, ref)),
          "expected separate x64 checkout and input paths")
    check(git(DRIVER, "merge-base", DRIVER_BASE, "HEAD") == DRIVER_BASE
          and not git(DRIVER, "diff", "--name-only", RUNTIME, "HEAD", "--", "src", "tests", "fixtures",
                      "runtime_frontend", "Cargo.toml", "Cargo.lock"), "expected driver-only work")
    for x in (a, b):
        source(x)
    check(apk.stat().st_size == 10359 and digest(apk) == APK_PIN
          and digest(a / "Cargo.lock") == digest(b / "Cargo.lock"), "original fixture or locked inputs differ")
    check(not any(os.environ.get(k) for k in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS",
              "CARGO_BUILD_RUSTFLAGS", "CARGO_TARGET_DIR", "CARGO_BUILD_TARGET_DIR",
              "CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS", "CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER",
              "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER", "LINK", "_LINK_")),
          "unexpected inherited compiler/linker overrides")
    for name, value in REF_PINS.items():
        check(digest(ref / name) == value, "exact prior official MSVC receipt changed")
    old, old_smoke = (json.loads((ref / name).read_text(encoding="utf-8")) for name in REF_PINS)
    check(old["runtime"] == RUNTIME and old["tree"] == TREE and old["driver"] == DRIVER_BASE
          and old_smoke["executable_sha256"] == old["normal"]["A"]["sha256"]
          and old_smoke["status"] == "PASS", "wrong MSVC reference")
    tool = json.loads(msvc.read_text(encoding="utf-8-sig"))
    check(tool["host"] == tool["target"] == "x64" and tool["vc_tools_version"] == old["msvc"]["vc_tools_version"]
          and tool["windows_sdk_version"] == old["msvc"]["windows_sdk_version"],
          "MSVC libraries / Windows SDK differ from reference; no substituted toolset")
    out.mkdir(parents=True, exist_ok=True)
    linker, info = pinned_coff()
    receipt = {"runtime": RUNTIME, "tree": TREE, "driver": git(DRIVER, "rev-parse", "HEAD"),
               "new_builds_same_host": True, "old_msvc_receipt_artifact": 17532415481,
               "msvc_sdk_inputs": tool, "pinned_rust_linker": info, "build": "Release, locked and offline",
               "recipe": ["-Clinker=<pinned sysroot rust-lld.exe>", "-Clinker-flavor=lld-link",
                          "-Clink-arg=/Brepro", "-Clink-arg=/PDBALTPATH:a64_runtime.pdb",
                          "--remap-path-prefix=<source,target>=/owned/...", "unchanged Release debug profile"],
               "source_product_default_changed": False, "post_link_bytes_modified": False,
               "executables_or_pdbs_uploaded": False, "signed_apk_rebuilt": False}
    dest = out / "optional-coff-reproducibility.json"
    if not info["coff_preflight_ok"]:
        receipt["outcome"] = "blocked-installed-coff-recipe-not-confirmed"
        report(dest, receipt)
        return
    receipt["outcome"] = "installed-coff-flags-confirmed-builds-not-yet-completed"
    report(dest, receipt)
    first, second = optional_build(a, "A", out, linker), optional_build(b, "B", out, linker)
    pair = OLD["same_pair"](first, second)
    equal = pair["comparison"]["exact_bytes_equal"]
    receipt.update(optional_pair=pair, outcome="bit-identical-optional-pair" if equal else "optional-pair-not-bit-identical",
                   checked_old_import_behavior={n: compare_reference(v[2], old["normal"]["A"])
                                                for n, v in (("A", first), ("B", second))})
    report(dest, receipt)
    current = [("A", first, a), ("B", second, b)] if equal else [("A", first, a)]
    old_modules = modules(old_smoke)
    receipt["checked_old_live_modules"] = {"old_msvc": old_modules, "comparisons": {}}
    receipt["signed_settings"] = {}
    for side, build, root in current:
        proof = run_smoke(build[0], root, apk, "optional-lld-link-" + side, out / ("smoke-" + side))
        check(proof["executable_sha256"] == build[2]["sha256"], "smoked executable differs from measured build")
        observed = modules(proof)
        receipt["checked_old_live_modules"]["comparisons"][side] = module_compare(old_modules, observed)
        receipt["signed_settings"][side] = {"status": proof["status"], "hash": proof["executable_sha256"],
             "worker_cwd_verified_unrelated_and_spaced": proof["worker_cwd_verified_unrelated_and_spaced"],
             "checks": proof["checks"], "modules": observed, "visible_window": False}
    check(digest(first[0]) == first[2]["sha256"] and digest(second[0]) == second[2]["sha256"]
          and digest(apk) == APK_PIN, "immutable input or executable changed")
    for root in (a, b):
        source(root)
    report(dest, receipt)
    print("WAVE71 " + json.dumps({"outcome": receipt["outcome"], "comparison": pair["comparison"],
                                  "sha256_A": first[2]["sha256"], "sha256_B": second[2]["sha256"],
                                  "smokes": list(receipt["signed_settings"])}))


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    sub = cli.add_subparsers(dest="command", required=True)
    p = sub.add_parser("measure")
    for k in ("a", "b", "apk", "out", "msvc", "reference"):
        p.add_argument("--" + k, type=Path, required=True)
    p = sub.add_parser("smoke")
    for k in ("runtime", "exe", "apk", "out"):
        p.add_argument("--" + k, type=Path, required=True)
    p.add_argument("--variant", choices=("optional-lld-link-A", "optional-lld-link-B"), required=True)
    args = cli.parse_args()
    if args.command == "measure":
        measure(args)
    else:
        runtime, exe, apk, out = (getattr(args, k).resolve() for k in ("runtime", "exe", "apk", "out"))
        source(runtime)
        check(exe == runtime / "target/release/a64_runtime.exe" and digest(apk) == APK_PIN,
              "unexpected selected test binary or original signed fixture")
        OLD["smoke"](exe, runtime, apk, args.variant, out)


if __name__ == "__main__":
    main()
