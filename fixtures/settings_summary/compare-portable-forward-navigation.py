"""Verify forward navigation on the original owned Windows APK, not Android UI."""
import argparse
import json
import re
import runpy
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path

SCENE = runpy.run_path(str(Path(__file__).with_name("compare-portable-linear-scene.py")))
BASELINE = "f5d5bed78500c07e4eb48ea1affa4049f1663a19"
Worker, check = SCENE["Worker"], SCENE["check"]
HEADER, TOKEN, SVG = SCENE["HEADER"], SCENE["TOKEN"], SCENE["SVG"]
PIN, SIZE = SCENE["PIN"], SCENE["SIZE"]
require_apk, sha256 = SCENE["require_apk"], SCENE["sha256"]


def checkout_exe(directory, revision):
    checkout = directory.resolve(strict=True)
    check(re.fullmatch(r"[0-9a-f]{40}", revision), "Expected a full candidate commit.")
    actual = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=checkout, text=True).strip()
    check(actual == revision, "Runtime checkout is not the expected exact commit.")
    subprocess.run(["git", "diff", "--quiet", "HEAD", "--"], cwd=checkout, check=True)
    return checkout, checkout / "target/release/a64_runtime.exe"


def preserve_svg(path, root, private_tokens):
    for element in root.iter():
        element.attrib.pop("data-action", None)
    ET.register_namespace("", SVG)
    body = ET.tostring(root, encoding="utf-8")
    check(all(token.encode() not in body for token in private_tokens), "Routing value escaped sanitization.")
    path.write_bytes(body)


def summary(worker, kind, count):
    line, body = worker.receive()
    header = HEADER.fullmatch(line or b"") if body is not None else None
    check(header and header[1].decode() == kind, f"Expected a {kind} Summary FRAME.")
    root = ET.fromstring(body)
    check(root.tag == f"{{{SVG}}}svg", "Summary was not emitted as host SVG.")
    rows = root.findall(f".//{{{SVG}}}g[@data-kind]")
    check(len(rows) == 1 and rows[0].get("data-kind") == "label", "Summary was not a separate label-only scene.")
    text = rows[0].findall(f"./{{{SVG}}}text")
    check(len(text) == 1 and text[0].text == f"Summary: {count}", "Guest Summary text did not match Intent count.")
    check(not any("data-action" in el.attrib for el in root.iter()), "Summary carried a stale action.")
    return root, header[2].decode("ascii"), int(header[3])


def increment_two(worker, actions):
    for count in ("1", "2"):
        worker.send(f"CLICK {actions[0]} 256")
        check(worker.frame("click", count)[1] == actions, "Increment changed the attached action identities.")


def measure(exe, apk, checkout, out, proof, forward):
    verified = proof["verified"]
    worker = Worker(exe, apk, checkout)
    try:
        settings, actions, first_marker, boot_steps = worker.frame("boot", "0")
        check(boot_steps > 0, "Settings boot missed guest execution.")
        increment_two(worker, actions)
        proof["settings_boot_guest_steps"] = boot_steps
        verified.append("real Settings SVG and Increment 0 to 1 to 2")
        if not forward:
            worker.send(f"CLICK {actions[1]} 256")
            worker.response(b"REJECT runtime\n")
            worker.send("STATE")
            check(worker.frame("state", "2")[1] == actions, "Baseline refusal changed the Settings scene.")
            verified.append("same Show summary action rejected in baseline; Settings remained at 2")
            worker.close()
            return

        preserve_svg(out / "settings-host-frame.svg", settings, [first_marker, *actions])
        # Settings' Summary path uses 12 instructions before the target's
        # constructor/onCreate. Twenty steps let the request be staged but
        # not complete the new host scene, exercising transition rollback.
        worker.send(f"CLICK {actions[1]} 20")
        worker.response(b"REJECT fuel\n")
        worker.send("STATE")
        check(worker.frame("state", "2")[1] == actions, "Failed Summary attempt changed live Settings.")
        verified.append("fuel-failed Summary preserved source frame, count 2 and source actions")

        worker.send(f"CLICK {actions[1]} 256")
        root, scene_marker, steps = summary(worker, "click", "2")
        check(steps > 20, "Forward frame did not measure both source and target guest steps.")
        proof["forward_guest_steps"] = steps
        check(scene_marker not in [first_marker, *actions], "Forward commit reused a source-scene routing value.")
        preserve_svg(out / "summary-host-frame.svg", root, [scene_marker, first_marker, *actions])
        verified.append("real distinct Show summary callback emitted actual Summary: 2 from its bound Intent")
        for retired in [*actions, first_marker, scene_marker]:
            worker.send(f"CLICK {retired} 256")
            worker.response(b"REJECT handle\n")
        worker.send("STATE")
        check(summary(worker, "state", "2")[1] == scene_marker, "Rejected handles changed the active Summary.")
        verified.append("Settings actions revoked after forward commit; read-only Summary had no action")
        worker.close()
    finally:
        worker.finish()

    fresh = Worker(exe, apk, checkout)
    try:
        _, fresh_actions, _, _ = fresh.frame("boot", "0")
        check(set(fresh_actions).isdisjoint(actions), "Cold launch reused source routing values.")
        for stale in actions:
            fresh.send(f"CLICK {stale} 256")
            fresh.response(b"REJECT handle\n")
        fresh.send(f"CLICK {fresh_actions[1]} 256")
        summary(fresh, "click", "0")
        fresh.close()
        verified.append("fresh process reset Settings to 0 and separately launched Summary: 0")
    finally:
        fresh.finish()


def main():
    parser = argparse.ArgumentParser()
    for f in ("before", "after", "fixture", "out"):
        parser.add_argument("--" + f, type=Path, required=True)
    parser.add_argument("--after-commit", required=True)
    args = parser.parse_args()
    apk = args.fixture.resolve(strict=True) / "settings-summary.apk"
    require_apk(apk)
    check([p.name for p in apk.parent.glob("*.apk")] == [apk.name], "Expected only the original owned APK.")
    check((apk.parent / "SHA256SUMS").read_text(encoding="utf-8").splitlines() == [f"{PIN}  {apk.name}"],
          "Original artifact manifest and pin disagree.")
    check(args.after_commit != BASELINE, "Candidate must differ from baseline.")
    old, old_exe = checkout_exe(args.before, BASELINE)
    new, new_exe = checkout_exe(args.after, args.after_commit)
    args.out.mkdir(parents=True, exist_ok=False)
    before = {"runtime_commit": BASELINE, "runtime_exe_sha256": sha256(old_exe), "verified": []}
    after = {"runtime_commit": args.after_commit, "runtime_exe_sha256": sha256(new_exe), "verified": []}
    proof = {
        "artifact": {"run_id": 50858470631, "artifact_id": 17462832469},
        "apk_sha256": PIN, "apk_bytes": SIZE,
        "before": before, "after": after, "outcome": "incomplete",
        "android_device_run": False, "back_verified": False,
    }
    try:
        measure(old_exe, apk, old, args.out, before, False)
        measure(new_exe, apk, new, args.out, after, True)
        proof["outcome"] = "verified-host-forward-with-live-guest-intent"
    except (ValueError, ET.ParseError, OSError, subprocess.SubprocessError) as error:
        proof["failure"] = TOKEN.sub("[redacted]", str(error))
        raise SystemExit(proof["failure"]) from None
    finally:
        require_apk(apk)
        proof["apk_sha256_verified_before_after_each_run"] = True
        rendered = json.dumps(proof, indent=2, ensure_ascii=False) + "\n"
        (args.out / "comparison.json").write_text(rendered, encoding="utf-8")
        print(rendered, end="")


if __name__ == "__main__":
    main()
