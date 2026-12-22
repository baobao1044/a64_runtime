"""Observe the private versioned host codec around exact signed-resource guest callbacks."""
import argparse
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import zipfile
from hashlib import sha256

OLD = runpy.run_path(str(Path(__file__).with_name("check-wave62-nested-input.py")))
PARENT = "6c8c7cd3f342da76bd3e7e807acfdeb651a9ce68"
RESULT = "WAVE63_TYPED_V1_CALLBACKS: Early slot picked | Late slot picked | No time picked | Early slot picked"


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for label in ("apk", "runtime", "out"):
        p.add_argument("--" + label, type=Path, required=True)
    a = p.parse_args()
    apk, runtime, out = [p.resolve() for p in (a.apk, a.runtime, a.out)]
    git, require, digest = (OLD[t] for t in ("git", "require", "digest"))
    revision = git(runtime, "rev-parse", "HEAD")
    require(sys.platform == "win32" and git(runtime, "rev-parse", "HEAD^") == PARENT
            and not git(runtime, "status", "--porcelain", "--untracked-files=no")
            and git(runtime, "diff", "--name-only", PARENT, "HEAD", "--", "src").splitlines() ==
            ["src/lib.rs", "src/portable_dex_vm.rs", "src/portable_nested_v1.rs"],
            "unexpected runtime/platform scope for the new in-memory adapter")
    pin = OLD["PIN"]
    require(apk.name == "daymark.apk" and apk.stat().st_size == OLD["APKSIZE"] and digest(apk) == pin,
            "not the exact original Daymark APK")
    build = json.loads((apk.parent / "build-provenance.json").read_text(encoding="utf-8"))
    require(build["apk_sha256"] == pin and build["source_commit"] == OLD["APK_BUILD_SOURCE"]
            and build["apk_signing_v2_verified"] is True, "original artifact provenance differs")
    with zipfile.ZipFile(apk) as z:
        require(sha256(z.read("res/layout/daymark.xml")).hexdigest() == OLD["LAYOUT_PIN"],
                "binary XML differs from the original staged witness")
    ids = OLD["compiled_ids"](apk.parent / "sdk-resources.txt")
    env = dict(os.environ, A64_WAVE62_APK=str(apk))
    env.update({"A64_WAVE62_" + key.replace("/", "_").upper(): value[2:] for key, value in ids.items()})
    out.mkdir(parents=True, exist_ok=True)
    witness = subprocess.run(
        ["cargo", "+1.100.1-" + OLD["TRIPLE"], "test", "--offline", "--locked", "--release", "--lib",
         OLD["FILTER"], "--", "--exact", "--ignored", "--nocapture", "--color", "never"],
        cwd=runtime, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=900,
    )
    (out / "controlled-host-codec-test.txt").write_text(witness.stdout, encoding="utf-8")
    print(witness.stdout)
    require(witness.returncode == 0 and "test result: ok. 1 passed; 0 failed" in witness.stdout
            and RESULT in witness.stdout and all(x in witness.stdout for x in (
                "WAVE63_ROUTE_GATES: actionless, bad packet, wrong endpoint, stale generation, fuel, close and cold proved",
                "WAVE63_PRECOMMIT: forced publication refusal saw staged guest text; before frame, route, decision and generation survived",
                "WAVE63_PRIVATE_ONLY: no worker route, SVG actions, original Daymark Activity, or Tk",
            )), "signed controlled stage/guest/codec transaction did not finish")
    exe = runtime / "target/release/a64_runtime.exe"
    original = subprocess.run([str(exe), "apk-portable-input-verified", str(apk), pin], cwd=runtime,
                              stdin=subprocess.DEVNULL, capture_output=True, timeout=15)
    exact_old_error = original.stderr.decode("utf-8", "replace").strip() == OLD["PROTOTYPE_STOP"]
    result = {"candidate": revision, "exact_owned_apk_sha256": pin, "apk_artifact": 17521941780,
              "original_apk_unchanged_after": digest(apk) == pin, "component_output_labels": RESULT.partition(": ")[2].split(" | "),
              "distinct_sibling_bounds": [[20, 60], [87, 60]], "typed_frame_and_event_v1": True,
              "malformed_stale_cross_owner_closed_and_actionless_refusal": True, "late_fuel_and_precommit_refusal": True,
              "original_daymark": {"exit": original.returncode, "stdout_bytes": len(original.stdout),
                                   "unchanged_linker_stop": OLD["PROTOTYPE_STOP"] if exact_old_error else None},
              "process_protocol_added": False, "svg_input": False, "tk_or_visible_window": False}
    with (out / "host-codec-measurement.json").open("x", encoding="utf-8") as f:
        json.dump(result, f, indent=2)
        f.write("\n")
    print("WAVE63 " + json.dumps(result))
    require(original.returncode == 1 and not original.stdout and exact_old_error and result["original_apk_unchanged_after"],
            "original Daymark no longer shows the unchanged exact first linker stop")


if __name__ == "__main__":
    main()
