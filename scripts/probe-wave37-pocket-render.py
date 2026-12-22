"""Prove exact captured-object static-to-private rendering without claiming Pocket Rally boot."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
import zipfile

BASE = "2f176edeb48e6f54aa89d9f9122763d65ff42df0"
DEX_PIN = "3648e82a157e5b2106cddf7769e5e84ba93d921703f246216b9d9bac4ec7c2c5"
XML_PIN = "2a6de8fb90a3637d7d5b12471e7cfb428c8669a3e4b02f59e7650ba95664f74d"
OBS = runpy.run_path(str(Path(__file__).with_name("probe-wave33-pocket-format.py")))
APK_PIN, APK_SIZE, ARSC_PIN, TRIPLE = (OBS[k] for k in ("APK_PIN", "APK_SIZE", "ARSC_PIN", "TRIPLE"))
digest, git, observe, require = (OBS[k] for k in ("digest", "git", "observe", "require"))
DEX_TEST = "dex::portable_bundle_metadata_tests::pinned_pocket_rally_bundle_shapes_and_next_unsupported_prototype"
FORMAT_TEST = OBS["TARGET"]
LAYOUT_TEST = "portable_dex_vm::tests::portable_xml_layout_inflates_pinned_pocket_rally_archive_for_controlled_guest"
RENDER_TEST = "portable_dex_vm::tests::portable_owned_render_uses_pinned_format_through_real_captured_private_call"
EXPECTED_DIFF = {
    ".github/workflows/a64-wave-37-pocket-render.yml",
    "docs/OWNED-POCKET-RALLY-PRIVATE-RENDER.md",
    "scripts/probe-wave37-pocket-render.py",
    "src/dex.rs", "src/portable_dex_link.rs", "src/portable_dex_vm.rs", "src/portable_dex_worker.rs",
}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("candidate", "baseline", "apk", "out"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    candidate, baseline, apk = (p.resolve(strict=True) for p in (args.candidate, args.baseline, args.apk))
    require(os.name == "nt", "signed Pocket Rally worker comparison requires Windows")
    revision = git(candidate, "rev-parse", "HEAD")
    require(git(candidate, "show", "-s", "--format=%P", revision) == BASE
            and git(baseline, "rev-parse", "HEAD") == BASE, "runtime source revision mismatch")
    require(set(git(candidate, "diff", "--name-only", BASE, revision).splitlines()) == EXPECTED_DIFF,
            "unexpected changes outside the static-to-private render slice and proof files")
    for image in (candidate, baseline):
        require(not git(image, "status", "--porcelain", "--untracked-files=no"), "dirty runtime checkout")
    require(apk.stat().st_size == APK_SIZE and digest(apk) == APK_PIN, "original APK byte pin mismatch")
    require((apk.parent / "SHA256SUMS").read_text(encoding="utf-8").strip() == f"{APK_PIN}  {apk.name}",
            "original APK manifest pin mismatch")
    provenance = json.loads((apk.parent / "build-provenance.json").read_text(encoding="utf-8"))
    require(provenance["apk_signing_v2_verified"] is True
            and provenance["apk_sha256"] == APK_PIN and provenance["apk_bytes"] == APK_SIZE,
            "original APK signing provenance mismatch")
    proof = {
        "apk_artifact": 17502978579, "apk_artifact_run": 50954473371, "apk_bytes": APK_SIZE,
        "apk_sha256": APK_PIN, "classes2_dex_sha256": DEX_PIN, "arsc_sha256": ARSC_PIN, "layout_xml_sha256": XML_PIN,
        "command": ["a64_runtime.exe", "apk-portable-input-verified", apk.name, APK_PIN, "1024"],
        "baseline": observe(baseline, apk), "candidate": observe(candidate, apk),
        "windows_x64_release": True, "android_device_verified": False, "visible_gui_verified": False,
        "typed_static_and_private_render_verified": False, "pinned_format_private_render_verified": False,
        "layout_semantics_verified_in_controlled_guest": False, "readonly_compiled_proto_witness": False,
        "wave33_formatted_resource_control": False, "activity_saved_state_verified": False,
    }
    out = args.out.resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    try:
        with tempfile.TemporaryDirectory(prefix="wave37-owned-proof-") as scratch:
            members = {}
            with zipfile.ZipFile(apk) as archive:
                for name, size, pin in (("classes2.dex", 2948, DEX_PIN), ("resources.arsc", 1108, ARSC_PIN),
                                        ("res/layout/scoreboard.xml", 1136, XML_PIN)):
                    matching = [info for info in archive.infolist() if info.filename == name]
                    require(len(matching) == 1 and matching[0].file_size == size, "unexpected owned member")
                    blob = archive.read(matching[0])
                    require(hashlib.sha256(blob).hexdigest() == pin, "owned member pin mismatch")
                    members[name] = Path(scratch) / Path(name).name
                    members[name].write_bytes(blob)
            environment = dict(os.environ, A64_WAVE34_POCKET_DEX=str(members["classes2.dex"]),
                               A64_WAVE33_POCKET_ARSC=str(members["resources.arsc"]), A64_WAVE36_POCKET_APK=str(apk))
            tool = ["cargo", f"+1.100.1-{TRIPLE}", "test", "--offline", "--locked", "--release", "--lib"]
            for flag, filt, options in (
                ("typed_static_and_private_render_verified", "portable_owned_render", []),
                ("pinned_format_private_render_verified", RENDER_TEST, ["--exact", "--ignored"]),
                ("layout_semantics_verified_in_controlled_guest", LAYOUT_TEST, ["--exact", "--ignored"]),
                ("readonly_compiled_proto_witness", DEX_TEST, ["--exact", "--ignored"]),
                ("wave33_formatted_resource_control", FORMAT_TEST, ["--exact", "--ignored"]),
            ):
                subprocess.run(tool + [filt, "--", *options, "--nocapture", "--color", "never"],
                               cwd=candidate, env=environment, check=True, timeout=600)
                proof[flag] = True
    finally:
        proof["apk_unchanged_after_run"] = apk.stat().st_size == APK_SIZE and digest(apk) == APK_PIN
        print(json.dumps(proof, indent=2))
        out.write_text(json.dumps(proof, indent=2) + "\n", encoding="utf-8")
    for label, expected in (("baseline", "unsupported portable parameter type"),
                            ("candidate", "unsupported portable owned object-plus-int void prototype")):
        result = proof[label]
        require(result["exit"] == 1 and result["stdout_bytes"] == 0
                and result["first_error"] == OBS["STOP_PREFIX"] + expected + '"))',
                f"{label} did not reach the asserted ordinary prototype gate")
    require(proof["apk_unchanged_after_run"], "signed APK changed")


if __name__ == "__main__":
    main()
