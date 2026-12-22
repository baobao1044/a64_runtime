"""Exact Windows signed-resource controlled nested guest proof. No protocol or Tk."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import zipfile

PARENT = "51bbb7637b97449cf5cfa6143100c49430acba87"
PIN = "a704dcbb8d060a23ff6eb26ff6f61ff74ada8c1ae22595a28ad252228f82f8fc"
LAYOUT_PIN = "253a35f6f83a74741a7382d2f2851d38f232dd39f287a934e4623cf175035881"
APK_BUILD_SOURCE = "f396fb8607ba4760e6268fd5e78de1ce71a606f6"
APKSIZE = 12317
TRIPLE = "x86_64-pc-windows-msvc"
FILTER = "portable_dex_vm::tests::original_signed_daymark_data_drives_real_nested_owned_guest_callbacks"
PROTOTYPE_STOP = r'Error: "portable text link: Dex(DexError(\"unsupported portable class flags\"))"'
RESULT = "WAVE62_CALLBACK_TEXT: Early slot picked | Late slot picked | No time picked | Early slot picked"
EXPECTED = {
    "layout/daymark", "id/heading", "id/status", "id/early_slot", "id/late_slot", "id/clear_choice",
    "string/early_result", "string/late_result", "string/unpicked",
}


def require(ok, detail):
    if not ok:
        raise ValueError(detail)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def git(path, *args):
    return subprocess.check_output(("git", "-C", str(path), *args), text=True, timeout=20).strip()


def compiled_ids(path):
    raw = path.read_text(encoding="utf-8")
    matches = re.findall(r"(?m)^\s*resource (0x[0-9a-fA-F]{8}) (?:(?:org\.a64runtime\.daymark):)?"
                         r"((?:id|layout|string)/[a-z_]+)(?=\s|$)", raw)
    ids = {}
    for value, name in matches:
        if name in EXPECTED:
            require(name not in ids, "ambiguous compiled resource ID")
            ids[name] = value.lower()
    require(set(ids) == EXPECTED and len(set(ids.values())) == len(EXPECTED), "incomplete compiled resource IDs")
    return ids


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "apk", "out"):
        parser.add_argument("--" + name, required=True, type=Path)
    a = parser.parse_args()
    runtime, apk, out = [x.resolve() for x in (a.runtime, a.apk, a.out)]
    revision = git(runtime, "rev-parse", "HEAD")
    require(sys.platform == "win32" and git(runtime, "rev-parse", "HEAD^") == PARENT
            and not git(runtime, "status", "--porcelain", "--untracked-files=no")
            and git(runtime, "diff", "--name-only", PARENT, "HEAD", "--", "src").splitlines()
            == ["src/portable_dex_vm.rs", "src/portable_dex_worker.rs", "src/text_frame.rs"],
            "unexpected candidate/runtime scope")
    require(apk.name == "daymark.apk" and apk.stat().st_size == APKSIZE and digest(apk) == PIN,
            "wrong original frozen signed Daymark")
    build = json.loads((apk.parent / "build-provenance.json").read_text(encoding="utf-8"))
    require(build["apk_sha256"] == PIN and build["apk_bytes"] == APKSIZE and build["layout_sha256"] == LAYOUT_PIN
            and build["source_commit"] == APK_BUILD_SOURCE and build["apk_signing_v2_verified"] is True,
            "the downloaded fixture provenance differs")
    with zipfile.ZipFile(apk) as archive:
        require(hashlib.sha256(archive.read("res/layout/daymark.xml")).hexdigest() == LAYOUT_PIN,
                "original Daymark binary layout differs")
    ids = compiled_ids(apk.parent / "sdk-resources.txt")
    out.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, A64_WAVE62_APK=str(apk))
    env.update({"A64_WAVE62_" + key.replace("/", "_").upper(): value[2:] for key, value in ids.items()})
    run = subprocess.run(
        ["cargo", f"+1.100.1-{TRIPLE}", "test", "--offline", "--locked", "--release", "--lib",
         FILTER, "--", "--exact", "--ignored", "--nocapture", "--color", "never"],
        cwd=runtime, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=900,
    )
    (out / "nested-controlled-test.txt").write_text(run.stdout, encoding="utf-8")
    print(run.stdout)
    require(run.returncode == 0 and "test result: ok. 1 passed; 0 failed" in run.stdout and RESULT in run.stdout
            and all(x in run.stdout for x in (
                "WAVE62_TYPED_BOUNDS: Early=(20,60) Late=(87,60), three unique live actions",
                "WAVE62_TRANSACTION: late fuel refusal at return pc=17",
                "WAVE62_WITHOUT_WIRE: public Daymark linker refusal and default nested-frame failure unchanged",
            )), "actual authored owned callbacks or nested transaction checks did not pass")
    exe = runtime / "target/release/a64_runtime.exe"
    actual = subprocess.run([str(exe), "apk-portable-input-verified", str(apk), PIN],
                            cwd=runtime, stdin=subprocess.DEVNULL, capture_output=True, timeout=15)
    exact_stop = actual.stderr.decode("utf-8", "replace").strip() == PROTOTYPE_STOP
    proof = {
        "candidate": revision, "runtime_exe_sha256": digest(exe), "apk_sha256": PIN, "apk_bytes": APKSIZE,
        "apk_original_artifact": 17521941780, "layout_sha256": LAYOUT_PIN, "resource_ids": ids,
        "controlled_guest_linked_and_executed": True, "actual_daymark_activity_executed": False,
        "controlled_component_event_results": RESULT.partition(": ")[2].split(" | "),
        "same_row_distinct_bounds": [[20, 60], [87, 60]], "same_original_apk_after": digest(apk) == PIN,
        "ordinary_legacy_original_apk_boot": {"exit": actual.returncode, "stdout_bytes": len(actual.stdout),
                                             "same_linker_error": PROTOTYPE_STOP if exact_stop else None},
        "stale_foreign_and_cold_actions": "checked", "late_partial_callback_budget_rollback": "checked",
        "wire_changed": False, "tk_changed": False, "no_public_frame_or_window": True,
    }
    with (out / "nested-component.json").open("x", encoding="utf-8") as f:
        json.dump(proof, f, indent=2)
        f.write("\n")
    print("WAVE62 " + json.dumps(proof))
    require(actual.returncode == 1 and not actual.stdout and exact_stop and proof["same_original_apk_after"],
            "original Daymark no longer matches its independent linker refusal")


if __name__ == "__main__":
    main()
