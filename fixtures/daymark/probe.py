"""Pin the independent Daymark APK and record boot separately from a component check."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import zipfile

HERE = Path(__file__).resolve().parent
BASE = "3fe9eb2dd625195b665ff7c695342643634bd29b"
TREE = "1a9e6763072ec635d553c5423f8a79667951b6b1"
APP = "org.a64runtime.daymark"
APK = "daymark.apk"
XML = "res/layout/daymark.xml"
TEST = "portable_dex_vm::tests::original_daymark_nested_layout_metadata_and_atomic_attach_refusal"
NAMES = ("layout/daymark", *(f"id/{i}" for i in (
    "main_column", "heading", "slot_row", "early_slot", "late_slot", "status", "clear_choice")))
SOURCE = {
    "app/src/main/AndroidManifest.xml": "11bbdb1b997ae52f62584a1ea565936a96d7836e522641a728c0c18d0c4a1605",
    "app/src/main/java/org/a64runtime/daymark/DaymarkActivity.java":
        "c2003a4b19add1a24d09a4c5dd10086f5a6f3f4d72c9d19853e9e5f0d8abbdfa",
    "app/src/main/res/layout/daymark.xml": "90c8b110c1619fd153723cf4c2f48d85abd81e2772c93fbc3f15d06210a7eb00",
    "app/src/main/res/values/strings.xml": "0d5ed5499be1005dd5cbbda8762bb704f70f15edbbc85ff2ac0b4b68e507e351",
    "ORACLE.txt": "02ba8de1cebf7d3c9b44811be51fddaf8a9e4dd382ecfcb95237198375eddc55",
    "settings.gradle": "179114d32520ba5d03e1fd2d46163ffe3f6818a589930b5c43b74b5cd6ab71df",
    "app/build.gradle": "8210a68e77aae96f2dddf8dbffb5d66f60c1fb18d69062fe9a8ce72da4b01900",
}
KNOWN_STAGES = {
    "signature verification:": "apk-admission-stop",
    "portable text byte pin:": "byte-pin-stop",
    "portable text package does not match": "byte-pin-stop",
    "portable text manifest:": "manifest-stop",
    "portable text class path:": "dex-path-stop",
    "portable text link:": "dex-link-stop",
    "portable text resources:": "resource-stop",
    "portable input boot:": "activity-boot-stop",
}


def check(ok, message):
    if not ok:
        raise ValueError(message)


def git(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args], text=True, timeout=20).strip()


def sha(blob):
    return hashlib.sha256(blob).hexdigest()


def json_write(dest, body):
    dest.parent.mkdir(parents=True, exist_ok=True)
    with dest.open("x", encoding="utf-8") as f:
        json.dump(body, f, indent=2)
        f.write("\n")


def source_guard():
    actual = {f.relative_to(HERE).as_posix() for f in (HERE / "app/src/main").rglob("*") if f.is_file()}
    check(actual == {p for p in SOURCE if p.startswith("app/src/main/")}
          and all(sha((HERE / p).read_bytes()) == digest for p, digest in SOURCE.items()),
          "independently authored SDK fixture or build inputs changed")


def apk_inventory(apk):
    check(apk.name == APK and 0 < apk.stat().st_size <= 2 * 1024 * 1024, "not the expected owned fixture name/size")
    contents = apk.read_bytes()
    with zipfile.ZipFile(apk) as z:
        names = z.namelist()
        check(len(names) == len(set(names)) and not any(n.startswith("lib/") for n in names)
              and {"AndroidManifest.xml", "classes.dex", "resources.arsc", XML} <= set(names)
              and sum(e.file_size for e in z.infolist()) <= 8 * 1024 * 1024, "unexpected owned ZIP inventory")
        check(z.testzip() is None, "APK standard-reader CRC check failed")
        return {"apk_sha256": sha(contents), "apk_bytes": len(contents), "resource_table_sha256": sha(z.read("resources.arsc")),
                "layout_member": XML, "layout_sha256": sha(z.read(XML)),
                "dex_members_sha256": {name: sha(z.read(name)) for name in names
                                       if re.fullmatch(r"classes(?:[2-9][0-9]*)?\.dex", name)}}


def sdk_resource_ids(path):
    raw = path.read_text(encoding="utf-8")
    slots = re.findall(
        r"(?m)^\s*resource (0x[0-9a-fA-F]{8}) (?:(?:org\.a64runtime\.daymark):)?"
        r"((?:id|layout)/[a-z_]+)(?=\s|$)", raw,
    )
    ids = {}
    for value, name in slots:
        if name in NAMES:
            check(name not in ids, "AAPT2 reported multiple definitions for a required resource")
            ids[name] = value.lower()
    check(set(ids) == set(NAMES) and len(set(ids.values())) == len(NAMES),
          "AAPT2 did not expose distinct generated IDs for the named independent resources")
    return ids


def freeze(apk):
    meta = apk_inventory(apk)
    verify = (apk.parent / "signing-verification.txt").read_text(encoding="utf-8")
    badging = (apk.parent / "sdk-badging.txt").read_text(encoding="utf-8")
    tree = (apk.parent / "sdk-layout-tree.txt").read_text(encoding="utf-8")
    check(re.search(r"(?m)^Verified using v2 scheme .*: true\s*$", verify)
          and re.search(r"(?m)^package: name='org\.a64runtime\.daymark'", badging)
          and re.search(r"(?m)^launchable-activity: name='org\.a64runtime\.daymark\.DaymarkActivity'", badging)
          and not re.search(r"(?m)^uses-permission", badging)
          and len(re.findall(r"(?m)^\s*E: LinearLayout\b", tree)) == 2,
          "official APK/signing/compiled layout metadata differs from the independent fixture")
    meta.update(app=APP, source_commit=git(HERE, "rev-parse", "HEAD"), agp="8.6.1", gradle="8.7", sdk=35,
                build_tools="35.0.0", signing="disposable runner-local AGP debug certificate",
                apk_signing_v2_verified=True, apk_zipalign_verified=True, sdk_download_enabled=False,
                sdk_terms_accepted_by_workflow=False,
                resource_ids=sdk_resource_ids(apk.parent / "sdk-resources.txt"))
    json_write(apk.parent / "build-provenance.json", meta)
    (apk.parent / "SHA256SUMS").write_text(f"{meta['apk_sha256']}  {APK}\n", encoding="ascii")
    print("WAVE59_PIN " + json.dumps(meta))
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8", newline="\n") as f:
            print(f"apk_sha256={meta['apk_sha256']}", file=f)
            print(f"apk_bytes={meta['apk_bytes']}", file=f)


def bind(a):
    apk = a.apk.resolve(strict=True)
    meta = apk_inventory(apk)
    built = json.loads((apk.parent / "build-provenance.json").read_text(encoding="utf-8"))
    check(meta["apk_sha256"] == a.pin and meta["apk_bytes"] == a.size
          and (apk.parent / "SHA256SUMS").read_text(encoding="ascii").splitlines() == [f"{a.pin}  {APK}"]
          and all(built[k] == v for k, v in meta.items()) and built["source_commit"] == git(HERE, "rev-parse", "HEAD")
          and built["apk_signing_v2_verified"] is True and built["apk_zipalign_verified"] is True
          and built["resource_ids"] == sdk_resource_ids(apk.parent / "sdk-resources.txt"),
          "original APK differs from its independent pre-runtime pin")
    return apk, built


def boot(a, apk, built):
    runtime = a.runtime.resolve(strict=True)
    check(sys.platform == "win32" and struct.calcsize("P") == 8 and git(runtime, "rev-parse", "HEAD") == BASE
          and git(runtime, "rev-parse", "HEAD^{tree}") == TREE
          and not git(runtime, "status", "--porcelain", "--untracked-files=no"),
          "worker is not Windows x64 exact unchanged Wave 58")
    exe = runtime / "target/release/a64_runtime.exe"
    process = subprocess.run([str(exe), "apk-portable-input-verified", str(apk), a.pin],
                             cwd=runtime, stdin=subprocess.DEVNULL, capture_output=True, timeout=15)
    err = process.stderr[:4096].decode("utf-8", "replace").strip()
    recognized = next((v for k, v in KNOWN_STAGES.items() if err.startswith('Error: "'+k)), None)
    for path in (runtime, apk, HERE, Path.cwd()):
        for spelling in (str(path), path.as_posix()):
            err = re.sub(re.escape(spelling), "<local-path>", err, flags=re.IGNORECASE)
    err = re.sub(r"\b[0-9a-fA-F]{72}\b", "[redacted frame handle]", err)
    same = sha(apk.read_bytes()) == a.pin
    observed = {"apk_sha256": a.pin, "apk_bytes": a.size, "driver_source": built["source_commit"],
                "runtime": BASE, "worker_sha256": sha(exe.read_bytes()), "exit": process.returncode,
                "stdout_bytes": len(process.stdout), "recognized_first_stop": recognized,
                "sanitized_first_error": err.splitlines()[:4] if recognized else [],
                "boot_probe": True, "visible_window": False, "android_device_run": False,
                "same_original_apk_after_run": same}
    json_write(a.out, observed)
    print("WAVE59_WINDOWS_ORIGINAL_BOOT " + json.dumps(observed))
    check(same and process.returncode == 1 and not process.stdout and recognized,
          "did not observe a recognized headless pre-frame runtime stop")


def component(a, apk, built):
    runtime = a.runtime.resolve(strict=True)
    check(git(runtime, "rev-parse", "HEAD") == built["source_commit"] and git(runtime, "rev-parse", "HEAD^") == BASE
          and not git(runtime, "status", "--porcelain", "--untracked-files=no"),
          "component test is not using the audited test-only exact public Wave 58 child")
    check(git(runtime, "diff", "--name-only", BASE, "HEAD", "--", "src") == "src/portable_dex_vm.rs",
          "unexpected runtime files changed for the test-only component")
    env = dict(os.environ, A64_WAVE59_APK=str(apk), A64_WAVE59_PIN=a.pin)
    for name, num in built["resource_ids"].items():
        env["A64_WAVE59_" + name.replace("/", "_").upper()] = num[2:]
    p = subprocess.run(["cargo", f"+1.100.1-{a.triple}", "test", "--offline", "--locked", "--release",
                        "--lib", TEST, "--", "--exact", "--ignored", "--nocapture", "--color", "never"],
                       cwd=runtime, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=900)
    out = a.out.parent
    out.mkdir(parents=True, exist_ok=True)
    (out / "component-test.txt").write_text(p.stdout, encoding="utf-8")
    print(p.stdout)
    proof = {"runtime_base": BASE, "test_driver": built["source_commit"], "triple": a.triple,
             "apk_sha256": a.pin, "layout_sha256": built["layout_sha256"], "resource_ids": built["resource_ids"],
             "strict_compiled_layout_proven": "DAYMARK_STRICT_AXML:" in p.stdout,
             "signature_verified_for_component": "DAYMARK_WINDOWS_SIGNED_COMPONENT:" in p.stdout,
             "controlled_attach_refusal_no_commit": "DAYMARK_WINDOWS_ATTACH_REFUSED:" in p.stdout,
             "original_app_execution": False, "visible_layout": False,
             "same_original_apk_after_run": sha(apk.read_bytes()) == a.pin}
    json_write(a.out, proof)
    check(not p.returncode and "test result: ok. 1 passed; 0 failed" in p.stdout
          and proof["strict_compiled_layout_proven"] and proof["same_original_apk_after_run"],
          "strict original compiled metadata test did not pass")
    if sys.platform == "win32":
        check(proof["signature_verified_for_component"] and proof["controlled_attach_refusal_no_commit"],
              "Windows signed component refusal proof missing")
    else:
        check(not proof["signature_verified_for_component"] and not proof["controlled_attach_refusal_no_commit"],
              "Linux must report only portable metadata")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("mode", choices=("source", "freeze", "boot", "component"))
    for n in ("apk", "runtime", "out"):
        p.add_argument("--" + n, type=Path)
    p.add_argument("--pin")
    p.add_argument("--size", type=int)
    p.add_argument("--triple")
    a = p.parse_args()
    source_guard()
    if a.mode == "source":
        print("Immutable independent QA source hashes verified.")
    elif a.mode == "freeze":
        freeze(a.apk)
    else:
        apk, built = bind(a)
        (boot if a.mode == "boot" else component)(a, apk, built)


if __name__ == "__main__":
    main()
