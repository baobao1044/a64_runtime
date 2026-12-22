"""Observe the exact owned nested Windows test bridge and separate real original-app stop."""
import argparse
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import zipfile
from hashlib import sha256

PREV = runpy.run_path(str(Path(__file__).with_name("check-wave62-nested-input.py")))
BASE = "eb95f5a34a79f26ebf286a8cae149f6bae881bfc"
TEST = "portable_dex_vm::tests::original_signed_nested_guest_through_actual_withdrawn_tk_test_pipe"


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for label in ("runtime", "apk", "out"):
        p.add_argument("--" + label, type=Path, required=True)
    a = p.parse_args()
    runtime, apk, out = [item.resolve() for item in (a.runtime, a.apk, a.out)]
    git, require, digest = (PREV[t] for t in ("git", "require", "digest"))
    source = git(runtime, "rev-parse", "HEAD")
    require(sys.platform == "win32" and git(runtime, "rev-parse", "HEAD^") == BASE
            and not git(runtime, "status", "--porcelain", "--untracked-files=no")
            and git(runtime, "diff", "--name-only", BASE, "HEAD", "--", "src") == "src/portable_dex_vm.rs",
            "unexpected production source/runner")
    diff = git(runtime, "diff", "--unified=0", BASE, "HEAD", "--", "src/portable_dex_vm.rs")
    hunks = [line for line in diff.splitlines() if line.startswith("@@")]
    require(len(hunks) == 1 and all(not line.startswith("-") or line.startswith("---")
                                    for line in diff.splitlines()),
            "the only Rust change must be the reviewed test additions")
    pin = PREV["PIN"]
    require(apk.name == "daymark.apk" and apk.stat().st_size == PREV["APKSIZE"] and digest(apk) == pin,
            "exact original signed Daymark APK required")
    build = json.loads((apk.parent / "build-provenance.json").read_text(encoding="utf-8"))
    require(build["apk_sha256"] == pin and build["source_commit"] == PREV["APK_BUILD_SOURCE"]
            and build["apk_signing_v2_verified"] is True, "unexpected original signing/build receipt")
    with zipfile.ZipFile(apk) as z:
        require(sha256(z.read("res/layout/daymark.xml")).hexdigest() == PREV["LAYOUT_PIN"],
                "original compiled nested layout differs")
    ids = PREV["compiled_ids"](apk.parent / "sdk-resources.txt")
    out.mkdir(parents=True, exist_ok=True)
    tk_receipt = out / "withdrawn-tk.json"
    env = dict(os.environ, A64_WAVE64_APK=str(apk), A64_WAVE64_PYTHON=sys.executable,
               A64_WAVE64_TK_REPORT=str(tk_receipt))
    env.update({"A64_WAVE64_" + key.replace("/", "_").upper(): value[2:] for key, value in ids.items()})
    test = subprocess.run(
        ["cargo", "+1.100.1-" + PREV["TRIPLE"], "test", "--offline", "--locked", "--release", "--lib",
         TEST, "--", "--exact", "--ignored", "--nocapture", "--color", "never"],
        cwd=runtime, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=900,
    )
    (out / "rust-bridge.txt").write_text(test.stdout, encoding="utf-8")
    print(test.stdout)
    require(test.returncode == 0 and "test result: ok. 1 passed; 0 failed" in test.stdout
            and "WAVE64_REAL_TK: four genuine controlled guest commits and two precise server refusals" in test.stdout
            and "WAVE64_TX: Rust rejected retired generation and late fuel after staged writes" in test.stdout,
            "actual signed-resource Rust ↔ Tk child did not pass")
    observed = json.loads(tk_receipt.read_text(encoding="utf-8"))
    require(observed["outcome"] == "passed-withdrawn-tk" and observed["accepted_actual_guest_callbacks"] == 4
            and observed["callbacks_from_real_tk_widgets"] == 5 and observed["six_bounded_requests"]
            and observed["local_stale_sent_nothing"] and observed["rust_stale_packet_refused"]
            and observed["late_fuel_rollback_kept_widgets"] and not observed["svg_input"]
            and not observed["visible_desktop"], "withdrawn Tk child receipt incomplete")
    exe = runtime / "target/release/a64_runtime.exe"
    original = subprocess.run([str(exe), "apk-portable-input-verified", str(apk), pin], cwd=runtime,
                              stdin=subprocess.DEVNULL, capture_output=True, timeout=15)
    stopped = original.stderr.decode("utf-8", "replace").strip() == PREV["PROTOTYPE_STOP"]
    result = {"test_revision": source, "exact_apk_sha256": pin, "apk_artifact": 17521941780,
              "original_apk_unchanged_after": digest(apk) == pin, "old_runtime_source": BASE,
              "original_signed_daymark": {"exit": original.returncode, "stdout_bytes": len(original.stdout),
                                          "known_stop": PREV["PROTOTYPE_STOP"] if stopped else None},
              "rust_child_reaped": True, "test_pipe_only": True, "product_transport_changed": False,
              "original_daymark_activity_ran": False, "hidden_tk": observed}
    with (out / "measurement.json").open("x", encoding="utf-8") as f:
        json.dump(result, f, indent=2)
        f.write("\n")
    print("WAVE64 " + json.dumps(result))
    require(stopped and original.returncode == 1 and not original.stdout and result["original_apk_unchanged_after"],
            "original Daymark boot differs from its public baseline")


if __name__ == "__main__":
    main()
