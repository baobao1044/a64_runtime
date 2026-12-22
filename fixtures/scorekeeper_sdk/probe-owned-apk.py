"""Audit independent Pocket Rally source and observe the signed Wave 30 worker."""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import runpy
import struct
import subprocess
import sys
import tempfile
import zipfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
WAVE30 = "a65156532986057f5adc497abe1f94c0592cdbc3"
APP = "org.a64runtime.scoreboard"
APK_NAME = "pocket-rally.apk"
FUEL = 1024  # Default verified input worker boot and click profile.
LIMIT = 2 * 1024 * 1024

SOURCE = {
    "ORACLE.md": "7e329f754715a624966dabad2342bb40d270906f80fe26af6d9e86c63694b6d3",
    "app/src/main/AndroidManifest.xml": "ee8b64eb9e3f06ea5dc12c81dfa99f373018752dbb0db52d5dbc0a4045352ec4",
    "app/src/main/java/org/a64runtime/scoreboard/ScoreActivity.java": "d969dfb7ab315947e0bd8a2ba7a0a383cf46b96dabedc94c2baf88b11c45b001",
    "app/src/main/res/layout/scoreboard.xml": "6e54afb43e39fc52995b1141585d920d3bce13990dc99b866dd47dba63fcacc5",
    "app/src/main/res/values/strings.xml": "b15593c43afe323bde83b3a97ba130bf2c40ca7f44e1f86db4215c3384acbbea",
}
EXPECTED_DIFF = {
    ".github/workflows/a64-wave-31-owned-pocket-rally.yml",
    "docs/OWNED-POCKET-RALLY-BASELINE.md",
    *("fixtures/scorekeeper_sdk/" + p for p in (
        *SOURCE, ".gitattributes", ".gitignore", "app/build.gradle", "settings.gradle",
        "build-owned-apk.ps1", "probe-owned-apk.py",
    )),
}
TAP_ORACLE = [("Bonus (+5)", 5), ("Pair (+2)", 7), ("Pair (+2)", 9), ("Bonus (+5)", 14)]
STARTUP_PREFIXES = (
    ("signature verification:", "admission-stop"),
    ("portable text byte pin:", "admission-stop"),
    ("portable text package does not match", "admission-stop"),
    ("portable text manifest:", "manifest-compatibility-stop"),
    ("no supported launcher Activity", "manifest-compatibility-stop"),
    ("portable text class path:", "dex-path-compatibility-stop"),
    ("portable text link:", "dex-link-compatibility-stop"),
    ("manifest launcher has no unique owned DEX definition", "dex-link-compatibility-stop"),
    ("portable text resources:", "resource-compatibility-stop"),
    ("portable input boot:", "activity-compatibility-stop"),
)


def require(ok: bool, why: str) -> None:
    if not ok:
        raise ValueError(why)


def git(cwd: Path, *args: str) -> str:
    return subprocess.check_output(("git", *args), cwd=cwd, text=True, timeout=20).strip()


def sha(path: Path) -> str:
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def audit_source() -> str:
    candidate = git(ROOT, "rev-parse", "HEAD")
    scope = git(ROOT, "rev-list", "--first-parent", f"{WAVE30}..{candidate}").splitlines()
    require(0 < len(scope) <= 3 and git(ROOT, "rev-parse", f"{scope[-1]}^") == WAVE30,
            "Wave 31 is not the bounded tests-only branch based on exact Wave 30")
    require(set(git(ROOT, "diff", "--name-only", WAVE30, candidate).splitlines()) == EXPECTED_DIFF,
            "unexpected change outside the independent source and proof harness")
    require(not git(ROOT, "status", "--porcelain", "--untracked-files=no"), "tracked checkout is dirty")
    actual = {p.relative_to(HERE).as_posix() for p in (HERE / "app/src/main").rglob("*") if p.is_file()}
    require(actual == set(SOURCE) - {"ORACLE.md"}, "extra, missing, or changed app inputs")
    for relative, digest in SOURCE.items():
        require(sha(HERE / relative) == digest, f"independently authored source changed: {relative}")
    return candidate



def archive_profile(apk: Path) -> dict:
    """Distinguish canonical extra fields from standard AGP local alignment.

    This profiles only our official build artifact, after independent signature
    and zipalign checks. It does not change what the runtime will admit.
    """
    report = {"status": "rejected", "phase": "size", "local_alignment_conventions": [],
              "central_directory_extra_fields_verified": False, "archive_crc_verified": False}
    try:
        size = apk.stat().st_size
        require(0 < size <= LIMIT, "owned APK exceeds the portable fixture size profile")
        raw = apk.read_bytes()
        report.update(apk_sha256=hashlib.sha256(raw).hexdigest(), apk_bytes=size)
        report["phase"] = "central-directory-read"
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            entries = z.infolist()
            names = [entry.filename for entry in entries]
            require(len(names) == len(set(names)) and {
                "AndroidManifest.xml", "classes.dex", "resources.arsc",
            }.issubset(names), "unexpected owned ZIP manifest/DEX/resource inventory")
            require(sum(entry.file_size for entry in entries) <= 8 * 1024 * 1024,
                    "owned fixture exceeds normal expansion limit")
            strict = runpy.run_path(str(HERE.parent / "settings_summary/verify-comparator-zip.py"))[
                "require_extra_tlvs"
            ]
            report["phase"] = "central-directory-extra"
            for e in entries:
                strict(e.extra, f"{e.filename} central directory")
            report["central_directory_extra_fields_verified"] = True

            report["phase"] = "local-extra"
            for e in entries:
                start = e.header_offset
                require(raw[start:start + 4] == b"PK\x03\x04", f"{e.filename}: missing local ZIP header")
                name_len, extra_len = struct.unpack_from("<HH", raw, start + 26)
                extra_start = start + 30 + name_len
                extra = raw[extra_start:extra_start + extra_len]
                require(len(extra) == extra_len, f"{e.filename}: truncated local extra area")
                try:
                    strict(extra, f"{e.filename} local header")
                except ValueError:
                    # AOSP zipflinger uses a zero-filled local padding buffer
                    # for aligned, stored payloads. Only the exact 4-byte
                    # alignment on this owned Android resource table is profiled;
                    # no central-directory or other malformed fields are accepted.
                    method = struct.unpack_from("<H", raw, start + 8)[0]
                    local_name = raw[start + 30:extra_start]
                    allowed = (
                        e.filename == "resources.arsc" and local_name == b"resources.arsc"
                        and method == e.compress_type == zipfile.ZIP_STORED
                        and extra_len == (-extra_start) % 4 and 1 <= extra_len <= 3
                        and extra == bytes(extra_len)
                    )
                    if not allowed:
                        raise
                    report["local_alignment_conventions"].append({
                        "entry": e.filename, "location": "local-file-header",
                        "zero_padding_bytes": extra_len, "data_alignment": 4,
                        "strict_zip_tlv_only_would_reject": True,
                    })
            report["contains_native_library"] = any(name.startswith("lib/") for name in names)
            report["phase"] = "standard-reader-crc"
            require(z.testzip() is None, "standard ZIP reader reported a CRC mismatch")
            report["archive_crc_verified"] = True
            report["status"] = ("official-local-alignment-only" if report["local_alignment_conventions"]
                                else "canonical")
            report["phase"] = "complete"
    except (ValueError, OSError, zipfile.BadZipFile, struct.error) as e:
        report["diagnostic"] = str(e)
    return report



def metadata_profile(badging: str, tree: str) -> dict:
    """Cross-check official compiled manifest semantics, not one summary spelling."""
    launch = f"{APP}.ScoreActivity"

    def badging_value(key: str) -> str | None:
        value = re.search(rf"(?m)^\s*{key}:\s*'([^']+)'", badging)
        return value[1] if value else None

    def manifest_number(key: str) -> int | None:
        field = re.search(
            rf"(?m)^\s*A:\s+[^\n=]*{key}(?:\([^\n)]*\))?\s*=\s*"
            r"(?:\(type [^)]+\)\s*)?[\"']?(0x[0-9a-fA-F]+|[0-9]+)(?=[\s\"']|$)", tree,
        )
        return int(field[1], 0) if field else None

    one_activity = len(re.findall(r"(?m)^\s*E:\s+activity\s*(?:\(|$)", tree)) == 1
    launcher_declared = (one_activity and (
        f'="{launch}"' in tree or '=".ScoreActivity"' in tree
    ) and '="android.intent.action.MAIN"' in tree
      and '="android.intent.category.LAUNCHER"' in tree)
    min_sdk = badging_value("sdkVersion")
    target_sdk = badging_value("targetSdkVersion")
    checks = {
        "package": bool(re.search(rf"(?m)^\s*package:\s+name='{re.escape(APP)}'", badging)
                        or re.search(rf'(?m)^\s*A:\s+package=\"{re.escape(APP)}\"', tree)),
        "launcher": bool(re.search(rf"(?m)^\s*launchable-activity:\s+name='{re.escape(launch)}'", badging)
                         or launcher_declared),
        "min_sdk_23": (min_sdk == "23" if min_sdk is not None else manifest_number("minSdkVersion") == 23),
        "target_sdk_35": (target_sdk == "35" if target_sdk is not None else manifest_number("targetSdkVersion") == 35),
        "manifest_tree_read": bool(re.search(r"(?m)^\s*E:\s+manifest\b", tree)),
        "no_declared_permissions": not bool(re.search(r"(?m)^\s*E:\s+uses-permission", tree)),
    }
    prior = {
        "package_line": bool(re.search(rf"(?m)^package: name='{re.escape(APP)}'", badging)),
        "launcher_line": bool(re.search(rf"(?m)^launchable-activity: name='{re.escape(launch)}'", badging)),
        "min_sdk_line": bool(re.search(r"(?m)^sdkVersion:'23'", badging)),
        "target_sdk_line": bool(re.search(r"(?m)^targetSdkVersion:'35'", badging)),
        "no_permission_or_native_summary_line": not bool(re.search(r"(?m)^(uses-permission|native-code):", badging)),
    }
    return {"verified": all(checks.values()), "checks": checks, "prior_summary_checks": prior}


def sanitize(stderr, roots) -> str:
    stderr.seek(0)
    msg = stderr.read(4096).decode("utf-8", errors="replace")
    for path in roots:
        for spelling in (str(path), path.as_posix()):
            msg = msg.replace(spelling, "<local-path>")
    # Frames and action handles are private to a worker lifetime. Never store them.
    msg = re.sub(r"\b[0-9a-fA-F]{72}\b", "[redacted session handle]", msg)
    return "\n".join(line.strip() for line in msg.splitlines()[:8]).strip()


def phase_from_error(msg: str) -> str:
    for prefix, phase in STARTUP_PREFIXES:
        if prefix in msg:
            return phase
    return "unclassified-startup-stop"


def visible_rows(frame) -> list[list[str | bool]]:
    return [[row.text, row.button] for row in frame.rows]


def assert_scene(frame, score: int, kind: str) -> None:
    expected = [
        ["Pocket Rally", False], [f"Score: {score}", False],
        ["Pair (+2)", True], ["Bonus (+5)", True],
    ]
    require(frame.kind == kind and not frame.can_back, "unexpected frame kind/navigation")
    require(visible_rows(frame) == expected, "rows do not match independent Pocket Rally oracle")
    require(all(row.action is not None for row in frame.rows if row.button),
            "visible buttons lack executable routes")
    require(len({row.action for row in frame.rows if row.button}) == 2,
            "buttons do not have distinct routes")


def probe(runtime: Path, apk: Path, digest: str, report: dict) -> None:
    sys.path.insert(0, str(runtime))
    from runtime_frontend.portable_input import Pipe, ProtocolError, Rejected

    exe = runtime / "target/release/a64_runtime.exe"
    argv = [str(exe), "apk-portable-input-verified", str(apk), digest, str(FUEL)]

    def session(want_clicks: bool, observations: list, child: dict) -> None:
        phase = "boot"
        valid_frame = False
        failure = None
        with tempfile.TemporaryFile(mode="w+b") as stderr:
            process = subprocess.Popen(
                argv, cwd=runtime, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=stderr,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            pipe = Pipe(process, timeout=10.0)
            try:
                frame = pipe.boot()
                valid_frame = True
                observations.append({"action": "boot", "rows": visible_rows(frame), "steps": frame.steps})
                assert_scene(frame, 0, "boot")
                if want_clicks:
                    for action, score in TAP_ORACLE:
                        phase = f"click {action}"
                        index = next(i for i, row in enumerate(frame.rows) if row.button and row.text == action)
                        frame = pipe.click(frame, index)
                        observations.append({"action": action, "rows": visible_rows(frame), "steps": frame.steps})
                        assert_scene(frame, score, "click")
                phase = "complete"
            except Rejected as err:
                failure = "worker-rejected"
                child["rejection"] = str(err)
            except (ProtocolError, OSError):
                failure = "worker-protocol-stop"
            except (ValueError, StopIteration) as err:
                failure = "oracle-mismatch"
                child["mismatch"] = str(err)
            finally:
                if failure and not valid_frame:
                    try:
                        process.wait(timeout=1.0)
                    except subprocess.TimeoutExpired:
                        pass
                try:
                    pipe.close(graceful=valid_frame)
                except (ProtocolError, OSError):
                    if failure is None:
                        failure = "worker-close-stop"
                child["exit_code"] = process.poll()
                child["stderr"] = sanitize(stderr, (runtime, apk, ROOT))
                child["phase"] = phase
        if failure:
            if phase == "boot" and not valid_frame and child["exit_code"] not in (0, None):
                failure = phase_from_error(child["stderr"])
            child["outcome"] = failure
        elif child["stderr"] or child["exit_code"] != 0:
            child["outcome"] = "worker-close-stop"
        else:
            child["outcome"] = "observed"

    first, cold = {}, {}
    report["initial_process"] = first
    report["observed"] = []
    session(True, report["observed"], first)
    if first["outcome"] != "observed":
        report["outcome"] = first["outcome"]
        report["first_runtime_stop"] = first["stderr"] or first.get("mismatch") or first.get("rejection")
        return

    report["cold_process"] = cold
    report["cold_observed"] = []
    session(False, report["cold_observed"], cold)
    if cold["outcome"] != "observed":
        report["outcome"] = cold["outcome"]
        report["first_runtime_stop"] = cold["stderr"] or cold.get("mismatch") or cold.get("rejection")
        return
    report["outcome"] = "all-android-qa-oracle-matched-in-headless-worker"
    report["first_runtime_stop"] = None


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--source-only", action="store_true")
    p.add_argument("--archive-profile", type=Path)
    p.add_argument("--badging", type=Path)
    p.add_argument("--manifest-tree", type=Path)
    p.add_argument("--runtime", type=Path)
    p.add_argument("--fixture", type=Path)
    p.add_argument("--expected-sha256")
    p.add_argument("--expected-bytes", type=int)
    p.add_argument("--out", type=Path)
    a = p.parse_args()

    source_commit = audit_source()
    print(f"Independent Pocket Rally sources match pins at {source_commit}.")
    if a.source_only:
        return 0
    if a.archive_profile is not None:
        require(a.out is not None and a.badging and a.manifest_tree,
                "archive profiling requires new --out and official AAPT2 metadata files")
        profile = archive_profile(a.archive_profile)
        profile["official_metadata"] = metadata_profile(a.badging.read_text(encoding="utf-8"),
                                                        a.manifest_tree.read_text(encoding="utf-8"))
        profile["eligible"] = (
            profile["status"] in {"canonical", "official-local-alignment-only"}
            and profile["official_metadata"]["verified"] and not profile.get("contains_native_library", True)
        )
        with a.out.open("x", encoding="utf-8") as f:
            json.dump(profile, f, indent=2)
            f.write("\n")
        print(json.dumps(profile, ensure_ascii=True))
        return 0
    require(os.name == "nt", "signed runtime baseline requires the hosted Windows x64 worker")
    require(all((a.runtime, a.fixture, a.expected_sha256, a.expected_bytes, a.out)),
            "missing fixture, runtime, pin, byte count, or output")
    runtime = a.runtime.resolve(strict=True)
    fixture = a.fixture.resolve(strict=True)
    out = a.out.resolve()
    apk = fixture / APK_NAME
    digest = a.expected_sha256
    require(re.fullmatch(r"[0-9a-f]{64}", digest) is not None, "invalid independent build pin")
    require(0 < a.expected_bytes <= LIMIT and apk.stat().st_size == a.expected_bytes, "pinned byte count differs")
    require((fixture / "SHA256SUMS").read_text(encoding="utf-8").splitlines() == [f"{digest}  {APK_NAME}"],
            "downloaded manifest differs from the build pin")
    require(sha(apk) == digest, "download has different bytes than the separately pinned APK")
    provenance = json.loads((fixture / "build-provenance.json").read_text(encoding="utf-8"))
    archive = json.loads((fixture / "zip-profile.json").read_text(encoding="utf-8"))
    require(archive["apk_sha256"] == digest and archive["apk_bytes"] == a.expected_bytes
            and archive["central_directory_extra_fields_verified"] is True
            and archive["archive_crc_verified"] is True
            and archive["status"] in {"canonical", "official-local-alignment-only"}
            and archive["eligible"] is True and archive["official_metadata"]["verified"] is True
            and archive["contains_native_library"] is False,
            "official metadata or strict central/CRC/local-alignment profiling did not permit this fixture baseline")
    require(provenance["project"] == APP and provenance["source_commit"] == source_commit
            and provenance["apk_sha256"] == digest and provenance["apk_bytes"] == a.expected_bytes
            and provenance["apk_signing_v2_verified"] is True,
            "build provenance differs from the checked-in independent source or artifact pin")
    require(git(runtime, "rev-parse", "HEAD") == WAVE30
            and not git(runtime, "status", "--porcelain", "--untracked-files=no"),
            "runtime is not an unchanged exact Wave 30 checkout")
    exe = runtime / "target/release/a64_runtime.exe"
    report = {
        "fixture": APP, "fixture_source_commit": source_commit, "apk_sha256": digest,
        "apk_bytes": a.expected_bytes, "official_apksigner_v2_verified_at_build": True,
        "fixture_zip_profile": archive,
        "runtime_commit": WAVE30, "runtime_exe_sha256": sha(exe),
        "command": ["a64_runtime.exe", "apk-portable-input-verified", APK_NAME, digest, str(FUEL)],
        "headless_windows_worker": True, "android_device_run": False, "visible_window": False,
        "outcome": "incomplete",
    }
    try:
        probe(runtime, apk, digest, report)
    finally:
        report["apk_unchanged_after_run"] = sha(apk) == digest
        out.parent.mkdir(parents=True, exist_ok=True)
        with out.open("x", encoding="utf-8") as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
            f.write("\n")
        print(json.dumps(report, indent=2, ensure_ascii=True))
    observed = {phase for _, phase in STARTUP_PREFIXES} | {
        "all-android-qa-oracle-matched-in-headless-worker", "oracle-mismatch", "worker-rejected",
    }
    return 0 if report["apk_unchanged_after_run"] and report["outcome"] in observed else 1


if __name__ == "__main__":
    raise SystemExit(main())
