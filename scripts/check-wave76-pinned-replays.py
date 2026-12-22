"""Replay two already-public test harnesses with only their runtime pin retargeted."""
import argparse
from contextlib import redirect_stdout
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import re
import runpy
import struct
import subprocess
import sys
from unittest.mock import patch

DRIVER = Path(__file__).resolve().parents[1]
RUNTIME = "3b6b24817a955250041a21715e68508b8876d1dc"
TREE = "40eb38a8e5df89aededa579a282e26bb0c01b051"
TRIPLE = "x86_64-pc-windows-msvc"
TOOLCHAIN = "+1.100.1-" + TRIPLE
SETTINGS_PIN = "0aaed041ef79486c8eb000faa1540dcb685ac2dc7012af878cbc4190ec415dd9"
UNICODE_PIN = "5430858fc5a92d166b5263074353d1b88d57d1c6da3cb4e65b6a333b4070fe33"
SVG_PIN = "d3dd775a330441710af869e7809154ba99a8a4e67e59d6e3ea0e60b6c3a72496"
AUDITS = {
    "soak": ("783daf64ef053d13f55474c1d3ebd16890313009", "7c72803c781a4e8ae14f47599fc235cf3fd0b836",
             "fixtures/settings_summary/soak-portable-sessions.py"),
    "unicode": ("c8457ea413a58995d00b63dafc1c7008600d9c09", "084d468023506f78dbe35c3854f5d36827162bfc",
                "fixtures/unicode_board/probe.py"),
}
ROUTE = re.compile(r"(?<![A-Za-z0-9])[0-9a-fA-F]{72}(?![A-Za-z0-9])")


def require(ok, why):
    if not ok:
        raise RuntimeError(why)


def git(cwd, *args):
    return subprocess.check_output(("git", "-C", str(cwd), *args), text=True,
                                   encoding="utf-8", timeout=30).strip()


def verify(root, rev, tree):
    require(git(root, "rev-parse", "HEAD") == rev and git(root, "rev-parse", "HEAD^{tree}") == tree
            and not git(root, "status", "--porcelain", "--untracked-files=no"),
            "expected a separate clean exact pinned checkout")


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def pin(path, size, checksum):
    require(path.stat().st_size == size and digest(path) == checksum, "fixture bytes do not match original pin")


def save(path, record):
    text = json.dumps(record, indent=2, ensure_ascii=True) + "\n"
    require(not ROUTE.search(text), "fixture protocol identity must not enter receipt")
    path.write_text(text, encoding="utf-8")


def load_safe(path):
    raw = path.read_text(encoding="utf-8")
    if ROUTE.search(raw):
        path.unlink()
        raise RuntimeError("discarded output containing fixture route identity")
    return json.loads(raw)


def invoke(path, variable, old, new, argv):
    # Test-only argument adapter. No source edit; all executed harness bodies,
    # safety limits, controls and oracles are the original public versions.
    entry = runpy.run_path(str(path))["main"]
    g = entry.__globals__
    require(g[variable] == old, "original historical runtime selector changed")
    with patch.dict(g, {variable: new}), patch.object(sys, "argv", [str(path), *argv]):
        # Original text output is not needed: retain only the parsed receipt.
        with redirect_stdout(io.StringIO()):
            return entry()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("scope", choices=("build", "soak", "unicode"))
    for name in ("runtime", "inputs", "out", "audit"):
        ap.add_argument("--" + name, type=Path, required=name != "audit")
    args = ap.parse_args()
    require(os.name == "nt" and struct.calcsize("P") == 8 and sys.version_info[:3] == (3, 15, 3),
            "expected Windows x64 CPython 3.15.3")
    runtime, inputs, out = (p.resolve() for p in (args.runtime, args.inputs, args.out))
    require(runtime != DRIVER and DRIVER not in out.parents and runtime not in out.parents
            and git(DRIVER, "merge-base", RUNTIME, "HEAD") == RUNTIME
            and set(git(DRIVER, "diff", "--name-only", RUNTIME, "HEAD").splitlines()) == {
                ".github/workflows/a64-wave-76-pinned-regressions.yml", "scripts/check-wave76-pinned-replays.py"},
            "expected only the two driver paths on a separate checkout")
    verify(runtime, RUNTIME, TREE)
    out.mkdir(parents=True, exist_ok=True)
    exe = runtime / "target/release/a64_runtime.exe"
    prov = out / "provenance.json"
    if args.scope == "build":
        rust = subprocess.check_output(("rustc", TOOLCHAIN, "-Vv"), cwd=runtime, text=True,
                                       encoding="utf-8", timeout=30).strip()
        require("host: " + TRIPLE in rust.splitlines(), "wrong Rust host")
        subprocess.run(("cargo", TOOLCHAIN, "build", "--offline", "--locked", "--release",
                        "--bin", "a64_runtime"), cwd=runtime, check=True, timeout=650)
        verify(runtime, RUNTIME, TREE)
        save(prov, {"runtime": RUNTIME, "runtime_tree": TREE, "driver": git(DRIVER, "rev-parse", "HEAD"),
                    "target": TRIPLE, "rust": rust, "exe_sha256": digest(exe), "exe_bytes": exe.stat().st_size,
                    "demo_built_or_published": False, "visible_desktop": False, "android_device": False})
        return
    exe_pin = load_safe(prov)["exe_sha256"]
    require(exe_pin == digest(exe), "not the exact single Release build")
    audit = args.audit.resolve(strict=True)
    rev, tree, path = AUDITS[args.scope]
    verify(audit, rev, tree)
    if args.scope == "soak":
        apk = inputs / "settings/settings-summary.apk"
        pin(apk, 10359, SETTINGS_PIN)
        result = invoke(audit / path, "RUNTIME_COMMIT", "f5b48c5941ed784f7ba502e580c5e4ef41696bca",
                        RUNTIME, ["--runtime", str(exe), "--fixture", str(apk.parent), "--out", str(out)])
        proof = load_safe(out / "soak.json")
        require(result == 0 and proof["outcome"] == "verified-isolated-host-session-soak"
                and proof["runtime_commit"] == RUNTIME and proof["runtime_exe_sha256"] == exe_pin
                and proof["apk_sha256"] == SETTINGS_PIN and proof["apk_pin_after"] and proof["runtime_pin_after"],
                "unchanged Settings owned session soak failed")
        require(proof["widths"] == [1, 2, 4] and proof["rounds"] == 2
                and proof["totals"] == {"commands":403,"accepted":233,"expected_rejections":170,"unexpected_errors":0},
                "original soak accounting or commands changed")
        expected = [(w, r) for w in (1, 2, 4) for r in (1, 2)]
        require([(b["width"], b["round"]) for b in proof["batches"]] == expected,
                "missing original overlapping width/rounds")
        for b in proof["batches"]:
            w = b["width"]
            require(len(b["sessions"]) == w and all(
                x["summary_counts_verified"] == [2+2*i, 3+2*i] and x["boot_zero_verified"]
                and (w == 1 or x["live_peer_isolation_verified"]) for i, x in enumerate(b["sessions"]))
                and b["fresh"]["boot_zero_verified"], "distinct or fresh worker witness missing")
        require(proof["divergent_interleaving"]["peak_live_processes"] == 2
                and len(proof["divergent_interleaving"]["verified"]) == 3, "A/B overlap evidence missing")
        print("WAVE76_SETTINGS_SOAK verified 1/2/4 overlaps, 403 commands, 170 expected refusals, zero unexpected")
        pin(apk, 10359, SETTINGS_PIN)
    else:
        apk = inputs / "unicode/unicode-board.apk"
        pin(apk, 10842, UNICODE_PIN)
        path_out = out / "unicode-board.json"
        old = {"855f1635e6dfe4f0f1d2b6f3bde434d68b85e232", "1c0fd87a0bf639eec38c3ccd8b1413e39d389b32"}
        try:
            invoke(audit / path, "PINNED_BASELINES", old, {RUNTIME},
                   ["windows", "--runtime", str(runtime), "--apk", str(apk), "--sha256", UNICODE_PIN,
                    "--bytes", "10842", "--out", str(path_out)])
        except (RuntimeError, ValueError, OSError, subprocess.SubprocessError):
            if path_out.is_file():
                load_safe(path_out)
            raise RuntimeError("original Unicode host worker or withdrawn Tk check failed") from None
        proof = load_safe(path_out)
        worker, tk = proof["worker"], proof["withdrawn_tk"]
        require(proof["status"] == "passed" and proof["runtime_revision"] == RUNTIME
                and proof["apk_sha256"] == UNICODE_PIN and worker["boot_dex_steps"] == 18 and worker["state_steps"] == 0
                and worker["framed_svg_bytes"] == 926 and worker["svg_scalars"] == 904
                and worker["svg_sha256"] == SVG_PIN and worker["close_acknowledged"]
                and worker["rows"] == tk["rows"] and tk["actual_label_count"] == 4
                and not tk["visible_window"] and not tk["window_selection_used"],
                "text, SVG byte hash or actual withdrawn Tk oracle changed")
        print("WAVE76_UNICODE exact 926-byte signed boot/STATE SVG and four withdrawn Tk labels match")
        pin(apk, 10842, UNICODE_PIN)
    require(digest(exe) == exe_pin, "runtime executable changed while replaying")
    verify(runtime, RUNTIME, TREE)
    verify(audit, rev, tree)
    save(out / f"{args.scope}-provenance.json", {"runtime": RUNTIME, "exe_sha256": exe_pin,
         "unchanged_harness_commit": rev, "only_harness_configuration_changed": "exact runtime commit pin",
         "original_artifact": {"soak": 17462832469, "unicode": 17511589751}[args.scope],
         "prior_witness": {"soak": 17493389770, "unicode": 17513535224}[args.scope]})


if __name__ == "__main__":
    main()
