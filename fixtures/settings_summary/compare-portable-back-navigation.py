"""Check retained host Back on the same original signed Settings APK."""
import argparse
import json
import runpy
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path

FORWARD = runpy.run_path(str(Path(__file__).with_name("compare-portable-forward-navigation.py")))
BASELINE = "15d19e15a53531e43b3fcdd7530569985ce78bb9"
Worker, check = FORWARD["Worker"], FORWARD["check"]
PIN, SIZE, TOKEN = FORWARD["PIN"], FORWARD["SIZE"], FORWARD["TOKEN"]
checkout_exe, sha256 = FORWARD["checkout_exe"], FORWARD["sha256"]
require_apk, increment_two = FORWARD["require_apk"], FORWARD["increment_two"]
summary, preserve_svg = FORWARD["summary"], FORWARD["preserve_svg"]


def measure(exe, apk, checkout, out, proof, supports_back):
    verified = proof["verified"]
    worker = Worker(exe, apk, checkout)
    try:
        _, first, settings_header, _ = worker.frame("boot", "0")
        if supports_back:
            worker.send("BACK")
            worker.response(b"REJECT protocol\n")
            worker.send(f"BACK {first[0]}")
            worker.response(b"REJECT handle\n")
            worker.send(f"BACK {settings_header}")
            worker.response(b"REJECT runtime\n")
            worker.send("STATE")
            _, again, header, _ = worker.frame("state", "0")
            check(again == first and header == settings_header, "Invalid Back changed initial Settings.")
            verified.append("malformed, button-token and empty-stack Back rejected with Settings 0 unchanged")
        increment_two(worker, first)
        worker.send(f"CLICK {first[1]} 256")
        _, first_summary_header, _ = summary(worker, "click", "2")
        verified.append("same original APK showed Settings 0 to 1 to 2 and real Summary: 2")
        if not supports_back:
            worker.send(f"BACK {first_summary_header}")
            worker.response(b"REJECT protocol\n")
            check_summary(worker, first_summary_header, "2")
            verified.append("Wave 15 has no Back command and remained in Summary: 2")
            worker.close()
            return

        worker.send(f"BACK {settings_header}")
        worker.response(b"REJECT handle\n")
        check_summary(worker, first_summary_header, "2")
        verified.append("old Settings frame token cannot Back out of the live Summary scene")

        worker.send(f"BACK {first_summary_header}")
        restored, current, restored_header, steps = worker.frame("back", "2")
        check(steps == 0, "Back unexpectedly executed guest instructions.")
        stale = [settings_header, first_summary_header, *first]
        check(set(current).isdisjoint(stale) and restored_header not in stale,
              "Restored Settings reused stale routing values.")
        preserve_svg(out / "restored-settings-host-frame.svg", restored, [*stale, restored_header, *current])
        proof["back_guest_steps"] = steps
        verified.append("Back restored retained Settings: 2 with no guest re-execution and fresh Button actions")

        for token in first:
            worker.send(f"CLICK {token} 256")
            worker.response(b"REJECT handle\n")
        worker.send(f"BACK {first_summary_header}")
        worker.response(b"REJECT handle\n")
        worker.send(f"BACK {restored_header}")
        worker.response(b"REJECT runtime\n")
        worker.send("STATE")
        check(worker.frame("state", "2")[1] == current, "Stale or empty-stack commands changed restored Settings.")
        verified.append("both original Button actions and stale Summary Back rejected; a second Back from Settings rejected")

        worker.send(f"CLICK {current[0]} 256")
        check(worker.frame("click", "3")[1] == current, "Fresh Increment failed to reuse the restored guest state.")
        worker.send(f"CLICK {current[1]} 256")
        next_summary, second_summary_header, _ = summary(worker, "click", "3")
        check(second_summary_header not in [*stale, *current, restored_header],
              "Second forward transition reused a retired token.")
        preserve_svg(out / "summary-three-host-frame.svg", next_summary,
                     [*stale, restored_header, second_summary_header, *current])
        verified.append("fresh restored Increment reached 3 and the actual next Activity displayed Summary: 3")

        worker.send(f"BACK {second_summary_header}")
        _, last, _, steps = worker.frame("back", "3")
        check(steps == 0 and set(last).isdisjoint([*first, *current]), "Repeated genuine Back did not refresh routing.")
        verified.append("a second forward/Back cycle retained Settings 3 and revoked its previous actions")
        worker.close()
    finally:
        worker.finish()

    fresh = Worker(exe, apk, checkout)
    try:
        _, actions, header, _ = fresh.frame("boot", "0")
        check(set(actions).isdisjoint([*first, *current, *last]), "Cold launch reused a previous action.")
        for token in [*first, *current, *last]:
            fresh.send(f"CLICK {token} 256")
            fresh.response(b"REJECT handle\n")
        fresh.send(f"BACK {second_summary_header}")
        fresh.response(b"REJECT handle\n")
        fresh.send(f"BACK {header}")
        fresh.response(b"REJECT runtime\n")
        fresh.send("STATE")
        check(fresh.frame("state", "0")[1] == actions, "Cold Settings changed after stale commands.")
        fresh.close()
        verified.append("fresh process cold-started at 0 with no Back state and no previously live actions")
    finally:
        fresh.finish()


def check_summary(worker, header, count):
    worker.send("STATE")
    check(summary(worker, "state", count)[1] == header, "Rejected Back changed current Summary.")


def main():
    parser = argparse.ArgumentParser()
    for f in ("before", "after", "fixture", "out"):
        parser.add_argument("--" + f, type=Path, required=True)
    parser.add_argument("--after-commit", required=True)
    args = parser.parse_args()
    apk = args.fixture.resolve(strict=True) / "settings-summary.apk"
    require_apk(apk)
    check([p.name for p in apk.parent.glob("*.apk")] == [apk.name], "Expected exactly one original APK.")
    check((apk.parent / "SHA256SUMS").read_text(encoding="utf-8").splitlines() == [f"{PIN}  {apk.name}"],
          "Original artifact manifest and pin disagree.")
    check(args.after_commit != BASELINE, "Candidate must differ from Wave 15.")
    old, old_exe = checkout_exe(args.before, BASELINE)
    new, new_exe = checkout_exe(args.after, args.after_commit)
    args.out.mkdir(parents=True, exist_ok=False)
    before = {"runtime_commit": BASELINE, "runtime_exe_sha256": sha256(old_exe), "verified": []}
    after = {"runtime_commit": args.after_commit, "runtime_exe_sha256": sha256(new_exe), "verified": []}
    proof = {
        "artifact": {"run_id": 50858470631, "artifact_id": 17462832469},
        "apk_sha256": PIN, "apk_bytes": SIZE, "before": before, "after": after,
        "outcome": "incomplete", "android_device_run": False,
        "host_preview_only": True, "general_activity_stack": False,
    }
    try:
        measure(old_exe, apk, old, args.out, before, False)
        measure(new_exe, apk, new, args.out, after, True)
        proof["outcome"] = "verified-host-back-with-retained-source"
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
