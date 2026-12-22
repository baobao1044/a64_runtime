"""Compare unchanged owned Pocket Rally against the candidate and prove a separate guest slice."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import zipfile

BASE = "fa1f7ad32b1831f928b8f817cdefbb55087dbb88"
FEATURE = "000d403cc2c18d0a06485d82c17ea0696df2734f"
APK_PIN = "f1e6dd65956df19ff5ed930ff3a861e5b3be23d25dbe2b09de7450e353d1e836"
ARSC_PIN = "ddccca841341acb717e4364efceef6bd8d1ea8899f2ae6e18c9e6edaa7ce3b81"
APK_SIZE = 11880
TRIPLE = "x86_64-pc-windows-msvc"
STOP_PREFIX = 'portable text link: Dex(DexError("'
TARGET = "portable_dex_vm::tests::portable_formatted_resource_executes_with_pinned_pocket_rally_table"
EXPECTED_DIFF = {
    ".github/workflows/a64-wave-33-pocket-format.yml",
    "docs/OWNED-POCKET-RALLY-FORMATTED-RESOURCES.md",
    "scripts/probe-wave33-pocket-format.py",
    "src/dex.rs", "src/dex_decode.rs", "src/lib.rs",
    "src/portable_dex_link.rs", "src/portable_dex_vm.rs", "src/portable_resource_int_format.rs",
}


def require(condition: bool, explanation: str) -> None:
    if not condition:
        raise RuntimeError(explanation)


def git(root: Path, *args: str) -> str:
    return subprocess.check_output(("git", *args), cwd=root, text=True, timeout=15).strip()


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def sanitized_dex_error(stderr: bytes) -> str | None:
    # Rust main returning Result prints a debug-quoted Error: wrapper.
    # Normalize the one expected printable content without publishing raw stderr.
    if len(stderr) > 512:
        return None
    error = stderr.decode("utf-8", "replace").strip()
    if error.startswith("Error: "):
        try:
            error = json.loads(error.removeprefix("Error: "))
        except ValueError:
            return None
    if not isinstance(error, str):
        return None
    pattern = re.escape(STOP_PREFIX) + r'([a-zA-Z0-9 _-]{1,120})"\)\)'
    return error if re.fullmatch(pattern, error) else None


def observe(root: Path, apk: Path) -> dict:
    exe = root / "target/release/a64_runtime.exe"
    before = digest(exe)
    args = ["apk-portable-input-verified", str(apk), APK_PIN, "1024"]
    proc = subprocess.run([str(exe), *args], input=b"CLOSE\n", capture_output=True,
                          cwd=root, timeout=35, check=False)
    require(digest(exe) == before, "runtime executable changed during the observed stop")
    return {
        "commit": git(root, "rev-parse", "HEAD"), "executable_sha256": before,
        "exit": proc.returncode, "stdout_bytes": len(proc.stdout),
        "first_error": sanitized_dex_error(proc.stderr),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--apk", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    root, baseline, apk = (p.resolve(strict=True) for p in (args.candidate, args.baseline, args.apk))
    require(os.name == "nt", "signed comparison must execute on hosted Windows x64")
    candidate = git(root, "rev-parse", "HEAD")
    require(git(root, "show", "-s", "--format=%P", candidate) == FEATURE
            and git(root, "show", "-s", "--format=%P", FEATURE) == BASE
            and git(baseline, "rev-parse", "HEAD") == BASE, "wrong exact baseline or candidate parent")
    require(set(git(root, "diff", "--name-only", BASE, candidate).splitlines()) == EXPECTED_DIFF,
            "unexpected change set outside formatted resources and proof")
    require(set(git(root, "diff", "--name-only", FEATURE, candidate).splitlines()) == {
        ".github/workflows/a64-wave-33-pocket-format.yml", "scripts/probe-wave33-pocket-format.py",
    }, "proof correction changed the tested runtime or unrelated paths")
    for checkout in (root, baseline):
        require(not git(checkout, "status", "--porcelain", "--untracked-files=no"), "tracked checkout is dirty")
    require(apk.stat().st_size == APK_SIZE and digest(apk) == APK_PIN, "immutable signed APK pin mismatch")
    require((apk.parent / "SHA256SUMS").read_text(encoding="utf-8").strip() == f"{APK_PIN}  {apk.name}",
            "APK build manifest differs")
    provenance = json.loads((apk.parent / "build-provenance.json").read_text(encoding="utf-8"))
    require(provenance["apk_signing_v2_verified"] is True
            and provenance["apk_sha256"] == APK_PIN and provenance["apk_bytes"] == APK_SIZE,
            "original signed build provenance differs")
    with zipfile.ZipFile(apk) as archive:
        resources = [entry for entry in archive.infolist() if entry.filename == "resources.arsc"]
        require(len(resources) == 1 and resources[0].file_size == 1108, "unexpected Pocket Rally resource table")
        table = archive.read(resources[0])
    require(hashlib.sha256(table).hexdigest() == ARSC_PIN, "original resource member pin mismatch")
    proof = {
        "apk_artifact": 17502978579, "apk_artifact_run": 50954473371,
        "apk_bytes": APK_SIZE, "apk_sha256": APK_PIN, "arsc_sha256": ARSC_PIN,
        "command": ["a64_runtime.exe", "apk-portable-input-verified", apk.name, APK_PIN, "1024"],
        "windows_x64_release": True, "visible_gui_verified": False, "android_device_verified": False,
        "baseline": observe(baseline, apk), "candidate": observe(root, apk),
        "controlled_guest_resource_execution": False,
    }
    out = args.out.resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    try:
        with tempfile.TemporaryDirectory(prefix="wave33-original-arsc-") as scratch:
            readonly_member = Path(scratch) / "resources.arsc"
            readonly_member.write_bytes(table)
            environment = dict(os.environ, A64_WAVE33_POCKET_ARSC=str(readonly_member))
            subprocess.run(
                ["cargo", f"+1.100.1-{TRIPLE}", "test", "--offline", "--locked", "--release",
                 "--lib", TARGET, "--", "--exact", "--ignored", "--nocapture", "--color", "never"],
                cwd=root, env=environment, check=True, timeout=600,
            )
            proof["controlled_guest_resource_execution"] = True
            proof["controlled_guest_oracle"] = ["Score: 1", "Score: 2"]
    finally:
        proof["apk_unchanged_after_run"] = (apk.stat().st_size == APK_SIZE and digest(apk) == APK_PIN)
        print(json.dumps(proof, indent=2))
        out.write_text(json.dumps(proof, indent=2) + "\n", encoding="utf-8")
    for image, first in (("baseline", "unsupported portable DEX type"),
                         ("candidate", "unsupported portable parameter type")):
        result = proof[image]
        require(result["exit"] != 0 and result["stdout_bytes"] == 0
                and result["first_error"] == STOP_PREFIX + first + '"))',
                f"{image} did not reach the expected ordinary portable DEX stop")
    require(proof["apk_unchanged_after_run"], "signed APK changed during measured run")


if __name__ == "__main__":
    main()
