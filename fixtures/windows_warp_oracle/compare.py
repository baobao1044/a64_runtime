"""Compare original software guest output and independent system WARP rows."""
import argparse
import json
import re
import subprocess
from pathlib import Path

BASE = "4411726bf7c7e4e2039bf1be18f253617878511f"
TREE = "c9191d68c8a3d8f789e91b0e3f81fad290e7de30"
TEST = "bionic_jni_bridge::owned_pbuffer::real_guest_egl_software_asymmetric_readback_and_recreate"


def check(ok, message):
    if not ok:
        raise ValueError(message)


def git(repo, *args):
    return subprocess.check_output(("git", "-C", str(repo), *args), text=True, timeout=20).strip()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--runtime", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    args = p.parse_args()
    runtime, out = args.runtime.resolve(), args.out.resolve()
    check(git(runtime, "rev-parse", "HEAD") == BASE and git(runtime, "rev-parse", "HEAD^{tree}") == TREE
          and not git(runtime, "status", "--porcelain", "--untracked-files=no"),
          "software witness must use unchanged exact public Wave 64")
    gate = json.loads((out / "warp-status.json").read_text(encoding="utf-8"))
    angle = json.loads((out / "angle-inventory.json").read_text(encoding="utf-8"))
    check(angle["angle_loaded"] is False and angle["actual_angle_qualified"] is False,
          "unprovisioned hosted ANGLE must not be used")
    cmd = ("cargo", "+1.100.1-x86_64-pc-windows-msvc", "test", "--offline", "--locked",
           "--release", "--lib", TEST, "--", "--exact", "--nocapture", "--color", "never")
    r = subprocess.run(cmd, cwd=runtime, text=True, stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, timeout=900)
    (out / "old-controlled-software.txt").write_text(r.stdout, encoding="utf-8")
    print(r.stdout)
    rows = [json.loads(line.removeprefix("EGL_WAVE27_PROOF ")) for line in r.stdout.splitlines()
            if line.startswith("EGL_WAVE27_PROOF ")]
    check(not r.returncode and "test result: ok. 1 passed; 0 failed" in r.stdout and len(rows) == 1,
          "missing actual existing owned ARM64 modeled-software proof")
    old = rows[0]
    check(old["backend"] == "software" and not old["angle_tested"] and not old["visible_window"]
          and old["guest_instructions"] == 821 and old["trap_calls"] == 63 and old["native_entries"] > 0
          and old["interpreter_steps"] == 0 and old["checked_readback_guards"]
          and (old["a_rows"], old["new_surface_rows"], old["b_rows"]) ==
          ("RRRRR|KGGKW|BBBBB", "KKK|KKK", "BWB|BWG"),
          "independent actual software bridge oracle or backend changed")
    proof = {"software_runtime": BASE, "software_guest_witness": old, "standalone_angle_qualified": False,
             "angle_result": "no approved standalone upstream x64 pair; candidates inventoried, not loaded",
             "warp_result": gate, "comparable_rows_match": False, "physical_gpu_claim": False,
             "android": False, "visible_window": False}
    if gate["outcome"] == "ran":
        raw = (out / "warp-readback.txt").read_text(encoding="utf-8").splitlines()
        fields = {}
        for line in raw:
            key, eq, value = line.partition("=")
            check(eq and key not in fields, "ambiguous standalone comparator transcript")
            fields[key] = value
        check(fields["api"] == "Direct3D11" and fields["driver"] == "D3D_DRIVER_TYPE_WARP"
              and fields["format"] == "DXGI_FORMAT_R8G8B8A8_UNORM"
              and fields["system_modules"] == "d3d11.dll,dxgi.dll,d3d10warp.dll"
              and int(fields["adapter_flags"]) & 2 and fields["renderer"]
              and re.fullmatch(r"0x[bB]([01])00", fields["feature_level"])
              and int(fields["first_pitch"]) >= 20 and int(fields["fresh_pitch"]) >= 12
              and int(fields["recreated_pitch"]) >= 12
              and gate["system_module_bytes_unchanged"] and gate["no_angle_loaded"],
              "standalone program did not prove the authorized preinstalled WARP backend")
        check(fields["first_guest_rows"] == old["a_rows"]
              and fields["fresh_clear_guest_rows"] == old["new_surface_rows"]
              and fields["recreated_guest_rows"] == old["b_rows"]
              and fields["first_d3d_rows"] == "BBBBB|KGGKW|RRRRR"
              and fields["recreated_d3d_rows"] == "BWG|BWB",
              "separate D3D11 WARP exact RGBA/full row oracle differs")
        proof["comparable_rows_match"] = True
        proof["system_warp_offscreen_observed"] = fields
        proof["normalization"] = "D3D11 is top-down; guest readback is increasing guest y"
        proof["fresh_texture_is_explicitly_cleared_on_warp"] = True
    with (out / "comparison.json").open("x", encoding="utf-8") as f:
        json.dump(proof, f, indent=2)
        f.write("\n")
    print("WAVE65 " + json.dumps(proof))
    check(gate["outcome"] in ("ran", "blocked", "attempt-blocked-or-failed"), "compiler or probe infrastructure failure")


if __name__ == "__main__":
    main()
