"""Recheck exact signed Daymark bytes, candidate VM attachment and independent SVG geometry."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
import zipfile

PARENT = "fa9ad3d2e0d106c79a4cbf38d2a67d1506bf3de1"
APKSOURCE = "f396fb8607ba4760e6268fd5e78de1ce71a606f6"
PIN = "a704dcbb8d060a23ff6eb26ff6f61ff74ada8c1ae22595a28ad252228f82f8fc"
XML_PIN = "253a35f6f83a74741a7382d2f2851d38f232dd39f287a934e4623cf175035881"
APK_BYTES = 12317
TEST = "portable_dex_vm::tests::original_daymark_nested_layout_atomic_attach_and_static_preview"
SVG = "{http://www.w3.org/2000/svg}"
STOP = r'Error: "portable text link: Dex(DexError(\"unsupported portable class flags\"))"'


def require(ok, error):
    if not ok:
        raise ValueError(error)


def git(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args], text=True, timeout=20).strip()


def sha(blob):
    return hashlib.sha256(blob).hexdigest()


def tree_geometry(path):
    # Independently observe the renderer output, not expected coordinates
    # emitted by the unit test. The format is an inert standalone SVG.
    root = ET.parse(path).getroot()
    require(root.tag == SVG + "svg" and root.attrib == {"width": "360", "height": "640", "viewBox": "0 0 360 640"}
            and len(root) == 1 and root[0].tag == SVG + "g" and len(root[0]) == 1,
            "nested proof is not the standalone inert preview")
    group = root[0][0]
    require(group.tag == SVG + "g" and group.attrib == {"data-flow": "vertical"} and len(group) == 4,
            "vertical layout parent missing")
    title, row, status, clear = group
    require(row.tag == SVG + "g" and row.attrib == {"data-flow": "horizontal"} and len(row) == 2,
            "ordinary nested horizontal siblings were flattened or dropped")

    def item(elem):
        require(elem.tag == SVG + "text" and set(elem.attrib) == {"x", "y"} and len(elem) == 0,
                "unsupported content or input metadata in the inert proof")
        return {"caption": elem.text, "x": int(elem.get("x")), "y": int(elem.get("y"))}

    heading, early, late, tally, reset = map(item, [title, row[0], row[1], status, clear])
    require([n["caption"] for n in [heading, early, late, tally, reset]] ==
            ["Daymark", "Early", "Late", "No time picked", "Clear choice"],
            "preview labels do not match the independent resource oracle")
    require(heading["y"] < early["y"] == late["y"] < tally["y"] < reset["y"]
            and 0 < early["x"] < late["x"] < 360 and reset["y"] < 640,
            "SVG does not put the siblings side by side inside the vertical parent")
    require(all(
        e.tag in {SVG + "svg", SVG + "g", SVG + "text"}
        and not any(k.startswith("on") or k in {"data-action", "data-kind", "href"} for k in e.attrib)
        for e in root.iter()
    ), "interactive or external content in the inert preview")
    return [heading, early, late, tally, reset]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "apk", "out"):
        p.add_argument("--" + name, type=Path, required=True)
    p.add_argument("--triple", required=True)
    a = p.parse_args()
    runtime, apk, out = [x.resolve() for x in (a.runtime, a.apk, a.out)]
    require(git(runtime, "rev-parse", "HEAD^") == PARENT
            and not git(runtime, "status", "--porcelain", "--untracked-files=no")
            and git(runtime, "diff", "--name-only", PARENT, "HEAD", "--", "src").splitlines() ==
            ["src/portable_dex_vm.rs", "src/text_frame.rs"], "unexpected candidate scope/source")
    require(apk.name == "daymark.apk" and apk.stat().st_size == APK_BYTES and sha(apk.read_bytes()) == PIN,
            "the exact original frozen signed APK is required")
    built = json.loads((apk.parent / "build-provenance.json").read_text(encoding="utf-8"))
    require(built["source_commit"] == APKSOURCE and built["apk_sha256"] == PIN
            and built["apk_signing_v2_verified"] is True and built["layout_sha256"] == XML_PIN,
            "original fixture provenance differs")
    with zipfile.ZipFile(apk) as z:
        require(sha(z.read("res/layout/daymark.xml")) == XML_PIN, "different original nested AXML")
    out.mkdir(parents=True, exist_ok=True)
    svg = out / "daymark-controlled-inert.svg"
    require(not svg.exists(), "preview destination must be new")
    env = dict(os.environ, A64_WAVE59_APK=str(apk), A64_WAVE59_PIN=PIN, A64_WAVE60_SVG=str(svg))
    for key, value in built["resource_ids"].items():
        require(re.fullmatch(r"(?:id|layout)/[a-z_]+", key) and re.fullmatch(r"0x[0-9a-f]{8}", value),
                "unexpected AAPT2 resource provenance")
        env["A64_WAVE59_" + key.replace("/", "_").upper()] = value[2:]
    command = ["cargo", f"+1.100.1-{a.triple}", "test", "--offline", "--locked", "--release", "--lib",
               TEST, "--", "--exact", "--ignored", "--nocapture", "--color", "never"]
    r = subprocess.run(command, cwd=runtime, env=env, text=True, stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, timeout=900)
    (out / "component.txt").write_text(r.stdout, encoding="utf-8")
    print(r.stdout)
    require(r.returncode == 0 and "test result: ok. 1 passed; 0 failed" in r.stdout
            and "DAYMARK_PLAN:" in r.stdout and "DAYMARK_STRICT_AXML:" in r.stdout,
            "the exact fixture did not prove the bounded orientation model")
    windows = sys.platform == "win32"
    signed = "DAYMARK_WINDOWS_SIGNED_COMPONENT:" in r.stdout
    attach = "DAYMARK_WINDOWS_ATTACH:" in r.stdout
    closed = "DAYMARK_WINDOWS_INTERACTIVE_CLOSED:" in r.stdout
    require(signed == attach == closed == svg.is_file() == windows,
            "Windows-only signed scene attachment or static preview coverage differs")
    report = {"candidate": git(runtime, "rev-parse", "HEAD"), "triple": a.triple, "input_sha256": PIN,
              "xml_sha256": XML_PIN, "tree_plan": "vertical with horizontal siblings", "signed_attachment": attach,
              "nested_interactive_frame_refused": closed, "inert_svg_geometry": tree_geometry(svg) if windows else None,
              "original_android_app_rendered": False, "visible_desktop": False}
    if windows:
        exe = runtime / "target/release/a64_runtime.exe"
        boot = subprocess.run([str(exe), "apk-portable-input-verified", str(apk), PIN],
                              stdin=subprocess.DEVNULL, capture_output=True, timeout=15, cwd=runtime)
        # Save only the already known diagnostic; do not preserve raw frames or handles.
        like_original = boot.stderr.decode("utf-8", "replace").strip() == STOP
        report["original_daymark_candidate_boot"] = {
            "exit": boot.returncode, "stdout_bytes": len(boot.stdout),
            "exact_unchanged_error": STOP if like_original else None,
        }
        require(boot.returncode == 1 and not boot.stdout and like_original,
                "the original APK did not stop at its unchanged DEX gate")
    report["immutable_apk_after"] = sha(apk.read_bytes()) == PIN
    require(report["immutable_apk_after"], "frozen original APK changed")
    with (out / "measurement.json").open("x", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
        f.write("\n")
    print("WAVE60 " + json.dumps(report))


if __name__ == "__main__":
    main()
