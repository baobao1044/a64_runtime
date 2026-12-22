"""Verify the independent owned fixture or observe it on the unchanged Wave 54 worker."""
from __future__ import annotations

import argparse
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import zipfile

HERE = Path(__file__).resolve().parent
APK = "garden-tally.apk"
APP = "org.a64runtime.gardentally"
SO = "lib/arm64-v8a/libgardentally.so"
SYM = "Java_org_a64runtime_gardentally_HarvestActivity_estimate"
RUNTIME = "cc5757580b562af9785b82ac7fd7a0374420b680"
TREE = "046da103d82e05b10a3110993b1843e125af9ede"
SOURCE = {
    "app/src/main/AndroidManifest.xml": "819ceccb78b08cd8d2294de912d590446d0a8e09448b9f9fb63249eca6634173",
    "app/src/main/cpp/CMakeLists.txt": "df9d8d7b7221095ad6a56511016aef813ff7b273f3a8eeeeaa4294be5d5cd14b",
    "app/src/main/cpp/gardentally.cpp": "a55ed9033bc5438834d515ee8fee26d6530332dd86baa3e9e0795f233d52bb33",
    "app/src/main/java/org/a64runtime/gardentally/GardenActivity.java":
        "64acf881821d2995dbb480a9de68db470255b4b166d4fee2fb917b9ade2f12e7",
    "app/src/main/java/org/a64runtime/gardentally/HarvestActivity.java":
        "9b345efdcb9dfad1c5fcc4443ff476aaa794ac0377c8b1f0804dd465801b1149",
    "ORACLE.txt": "1498610d9847c5f71df31630a85b7f2d6baae94ea7227f359cec6404f0a0b7f5",
    "settings.gradle": "5e71b1830965aaf26173064c5b24cd146d59ba4f95538d888429d319bfb6a8c1",
    "app/build.gradle": "074d3a7d6acc3c989d321aaf74efb0211fde258b57ea3ca2786524497515055e",
}
STARTUP_STAGES = {
    "signature verification:": "signature-admission",
    "portable text byte pin:": "byte-pin-admission",
    "portable text package does not match": "package-admission",
    "portable text manifest:": "manifest-compatibility",
    "no supported launcher Activity": "manifest-compatibility",
    "portable text class path:": "dex-path-compatibility",
    "portable text link:": "dex-link-compatibility",
    "manifest launcher has no unique owned DEX definition": "dex-link-compatibility",
    "portable text resources:": "resource-compatibility",
    "portable input boot:": "activity-compatibility",
}


def check(ok, why):
    if not ok:
        raise ValueError(why)


def sha(path):
    with path.open("rb") as f:
        return file_digest(f, "sha256").hexdigest()


def git(path, *args):
    return subprocess.check_output(["git", "-C", str(path), *args],
                                   text=True, timeout=20).strip()


def audit_source():
    actual = {p.relative_to(HERE).as_posix() for p in (HERE / "app/src/main").rglob("*") if p.is_file()}
    check(actual == {f for f in SOURCE if f.startswith("app/src/main/")}, "owned app source inventory changed")
    check(all(sha(HERE / p) == pin for p, pin in SOURCE.items()), "owned input changed since QA handoff")


def inspect_apk(path):
    check(0 < path.stat().st_size <= 2 * 1024 * 1024, "unexpected fixture size")
    with zipfile.ZipFile(path) as z:
        members = z.namelist()
        check(len(members) == len(set(members))
              and {"AndroidManifest.xml", "classes.dex", "resources.arsc", SO} <= set(members)
              and [name for name in members if name.startswith("lib/") and name.endswith(".so")] == [SO]
              and sum(e.file_size for e in z.infolist()) <= 8 * 1024 * 1024,
              "unexpected SDK-built owned APK member inventory")
        check(z.testzip() is None, "standard ZIP reader found a CRC error")
        elf = z.read(SO)
        check(elf[:6] == b"\x7fELF\x02\x01" and struct.unpack_from("<HH", elf, 16) == (3, 183),
              "owned provider is not an ELF64 little-endian AArch64 DSO")
        return {"apk_sha256": sha(path), "apk_bytes": path.stat().st_size,
                "native_member": SO, "native_sha256": sha256(elf).hexdigest(),
                "native_bytes": len(elf), "native_elf": "ELF64 AArch64 ET_DYN",
                "native_jni_export": SYM, "standard_zip_crc_verified": True}, elf


def write(path, payload):
    with path.open("x", encoding="utf-8") as out:
        json.dump(payload, out, indent=2)
        out.write("\n")


def run_llvm(args):
    return subprocess.check_output([str(x) for x in args], text=True, encoding="utf-8", timeout=30)


def freeze(a):
    meta, elf = inspect_apk(a.apk)
    verify = (a.apk.parent / "signing-verification.txt").read_text(encoding="utf-8")
    badging = (a.apk.parent / "sdk-badging.txt").read_text(encoding="utf-8")
    check(re.search(r"(?m)^Verified using v2 scheme .*: true\s*$", verify)
          and re.search(r"(?m)^package: name='org\.a64runtime\.gardentally'", badging)
          and re.search(r"(?m)^launchable-activity: name='org\.a64runtime\.gardentally\.GardenActivity'", badging)
          and re.search(r"(?m)^native-code:\s*'arm64-v8a'\s*$", badging)
          and not re.search(r"(?m)^uses-permission", badging),
          "official Android build/signing/metadata did not describe the expected owned APK")
    with tempfile.TemporaryDirectory(prefix="garden-elf-") as tmp:
        provider = Path(tmp) / "libgardentally.so"
        provider.write_bytes(elf)
        elfinfo = run_llvm([a.llvm / "llvm-readelf.exe", "--file-header", "--dyn-syms", provider])
        check(re.search(rf"(?m)^\s*\d+:\s+[0-9a-fA-F]+\s+[1-9]\d*\s+FUNC\s+GLOBAL\s+DEFAULT\s+\d+\s+{SYM}\s*$", elfinfo),
              "compiled ELF does not define the expected public JNI export")
        disasm = run_llvm([a.llvm / "llvm-objdump.exe", f"--disassemble-symbols={SYM}", provider])
        # Retain only the named function, not temporary absolute paths.
        match = re.search(rf"(?m)^[0-9a-fA-F]+ <{SYM}>:\s*\n(?P<ops>(?:[ \t]+[0-9a-fA-F]+:.*\n)+)", disasm)
        check(match and re.search(r"\bret\b", match["ops"]), "no bounded owned JNI function disassembly")
        (a.apk.parent / "arm64-provider-disassembly.txt").write_text(match[0], encoding="utf-8")
    meta.update(source_commit=git(HERE, "rev-parse", "HEAD"), apk_signing_v2_verified=True,
                zipalign_verified=True, independent_qa_source_pinned=True,
                agp="8.6.1", gradle="8.7", sdk=35, build_tools="35.0.0",
                ndk="27.3.13750724", sdk_cmake="3.30.5", android_device_run=False,
                jni_executed=False, licenses_accepted_by_workflow=False,
                signing="disposable runner-local AGP debug key; certificate only")
    write(a.apk.parent / "build-provenance.json", meta)
    (a.apk.parent / "SHA256SUMS").write_text(f"{meta['apk_sha256']}  {APK}\n", encoding="ascii")
    print("WAVE57_APK_PIN " + json.dumps(meta))
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8", newline="\n") as out:
            for key in ("apk_sha256", "apk_bytes"):
                print(f"{key}={meta[key]}", file=out)


class CountReads:
    """Observe response size without storing frames or action handles."""
    def __init__(self, stream):
        self.stream = stream
        self.consumed = 0

    def readline(self, n):
        data = self.stream.readline(n)
        self.consumed += len(data)
        return data

    def read(self, n):
        data = self.stream.read(n)
        self.consumed += len(data)
        return data

    def close(self):
        return self.stream.close()


def available_rows(frame):
    return [[row.text, row.button] for row in frame.rows]


def garden(frame, kind, beans, peas):
    check(frame.kind == kind and not frame.can_back
          and available_rows(frame) == [["Garden Tally", False], [f"Beans: {beans}", False],
                                        [f"Peas: {peas}", False], ["Plant bean", True],
                                        ["Plant pea", True], ["Estimate harvest", True]],
          "frame does not match the independent Garden Tally oracle")
    routes = [row.action for row in frame.rows if row.button]
    check(None not in routes and len(set(routes)) == 3, "Garden Tally lacks three distinct input routes")


def harvest(frame, pods):
    check(frame.kind == "click" and frame.can_back
          and available_rows(frame) == [["Harvest Estimate", False], [f"Estimated pods: {pods}", False]],
          "frame does not match the independent Harvest Estimate oracle")


def sanitize(raw, paths):
    msg = raw.decode("utf-8", errors="replace")
    for path in paths:
        for spelling in (str(path), path.as_posix()):
            msg = re.sub(re.escape(spelling), "<local-path>", msg, flags=re.IGNORECASE)
    msg = re.sub(r"\b[0-9a-fA-F]{72}\b", "[redacted session handle]", msg)
    return "\n".join(l.strip() for l in msg.splitlines()[:4]).strip()


def native_worker(runtime, apk, pin, report):
    sys.path.insert(0, str(runtime))
    from runtime_frontend.portable_input import Pipe, ProtocolError, Rejected

    exe = runtime / "target/release/a64_runtime.exe"
    report["runtime_exe_sha256"] = sha(exe)

    def session(cold):
        session_report = {"cold": cold, "observed": [], "phase": "boot"}
        report["sessions"].append(session_report)
        with tempfile.TemporaryFile(mode="w+b") as stderr:
            proc = subprocess.Popen([str(exe), "apk-portable-input-verified", str(apk), pin],
                                    cwd=runtime, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                    stderr=stderr, creationflags=subprocess.CREATE_NO_WINDOW)
            counter = CountReads(proc.stdout)
            proc.stdout = counter
            pipe = Pipe(proc, timeout=10.0)
            healthy = False

            def mark(phase, frame):
                session_report["observed"].append({"phase": phase, "rows": available_rows(frame),
                                                   "guest_steps": frame.steps})
                return frame

            try:
                frame = mark("boot", pipe.boot())
                garden(frame, "boot", 0, 0)
                if cold:
                    session_report["phase"] = "cold-harvest"
                    harvest(mark("cold-harvest", pipe.click(frame, 5)), 0)
                else:
                    for row, beans, peas in [(3, 1, 0), (3, 2, 0), (4, 2, 1), (4, 2, 2), (4, 2, 3)]:
                        session_report["phase"] = "plant"
                        frame = mark("plant", pipe.click(frame, row))
                        garden(frame, "click", beans, peas)
                    session_report["phase"] = "first-harvest"
                    frame = mark("harvest", pipe.click(frame, 5))
                    harvest(frame, 35)
                    session_report["phase"] = "back"
                    frame = mark("back", pipe.back(frame))
                    garden(frame, "back", 2, 3)
                    session_report["phase"] = "plant-after-back"
                    frame = mark("plant", pipe.click(frame, 3))
                    garden(frame, "click", 3, 3)
                    session_report["phase"] = "second-harvest"
                    harvest(mark("harvest", pipe.click(frame, 5)), 42)
                session_report["phase"] = "complete"
                healthy = True
            except Rejected as error:
                session_report["worker_refused"] = str(error)
            except ProtocolError:
                session_report["protocol_stop"] = True
            except ValueError as error:
                session_report["oracle_mismatch"] = str(error)
            finally:
                if not healthy:
                    try:
                        proc.wait(timeout=1)
                    except subprocess.TimeoutExpired:
                        pass
                try:
                    pipe.close(graceful=healthy)
                finally:
                    stderr.seek(0)
                    err = sanitize(stderr.read(4096), (runtime, apk, HERE, Path.cwd()))
                    session_report.update(exit_code=proc.poll(), response_bytes_consumed=counter.consumed,
                                          sanitized_stderr=err)
            if healthy and proc.returncode == 0 and not err:
                return "oracle-matched"
            if (session_report["phase"] == "boot" and proc.returncode == 1 and not counter.consumed
                    and not session_report["observed"]):
                return next((stage + "-stop" for prefix, stage in STARTUP_STAGES.items()
                             if prefix in err), "unclassified-worker-error")
            if "worker_refused" in session_report:
                return "worker-refused"
            if "oracle_mismatch" in session_report:
                return "observed-oracle-mismatch"
            return "unexpected-worker-error"

    outcome = session(cold=False)
    if outcome == "oracle-matched":
        outcome = session(cold=True)
    report["outcome"] = outcome
    report["packaged_jni_output_oracle_matched"] = outcome == "oracle-matched"
    report["jni_path_not_reached"] = (len(report["sessions"]) == 1
                                      and not report["sessions"][0]["observed"]
                                      and report["sessions"][0]["phase"] == "boot")


def baseline(a):
    check(os.name == "nt" and struct.calcsize("P") == 8, "baseline requires Windows x64")
    runtime, apk = a.runtime.resolve(strict=True), a.apk.resolve(strict=True)
    check(git(runtime, "rev-parse", "HEAD") == RUNTIME and git(runtime, "rev-parse", "HEAD^{tree}") == TREE
          and not git(runtime, "status", "--porcelain", "--untracked-files=no"),
          "runtime must be an unchanged Wave 54 checkout")
    meta, _ = inspect_apk(apk)
    build = json.loads((apk.parent / "build-provenance.json").read_text(encoding="utf-8"))
    check(re.fullmatch(r"[a-f0-9]{64}", a.pin)
          and a.pin == meta["apk_sha256"] and a.size == meta["apk_bytes"]
          and all(build[k] == v for k, v in meta.items())
          and build["apk_signing_v2_verified"] is True and build["zipalign_verified"] is True
          and build["source_commit"] == git(HERE, "rev-parse", "HEAD")
          and (apk.parent / "SHA256SUMS").read_text(encoding="ascii").splitlines() == [f"{a.pin}  {APK}"],
          "downloaded fixture is not the independently frozen original build artifact")
    report = {**meta, "runtime_commit": RUNTIME, "source_commit": build["source_commit"],
              "command": ["a64_runtime.exe", "apk-portable-input-verified", APK, a.pin],
              "headless_windows_worker": True, "visible_window": False, "android_device_run": False,
              "sibling_fixture_control_separate": True, "sessions": [], "outcome": "incomplete"}
    try:
        native_worker(runtime, apk, a.pin, report)
    finally:
        report["same_apk_after"] = sha(apk) == a.pin
        report["runtime_unchanged"] = (git(runtime, "rev-parse", "HEAD") == RUNTIME
                                       and not git(runtime, "status", "--porcelain", "--untracked-files=no"))
        # Report any first stop, even if this is an infrastructure failure.
        a.out.parent.mkdir(parents=True, exist_ok=True)
        write(a.out, report)
        print("WAVE57_MEASURED " + json.dumps(report))
    normal = {"oracle-matched", "worker-refused", "observed-oracle-mismatch"}
    normal.update(s + "-stop" for s in STARTUP_STAGES.values())
    check(report["same_apk_after"] and report["runtime_unchanged"] and report["outcome"] in normal,
          "baseline did not reach a recognized application result")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("mode", choices=("source", "freeze", "baseline"))
    p.add_argument("--apk", type=Path)
    p.add_argument("--llvm", type=Path)
    p.add_argument("--runtime", type=Path)
    p.add_argument("--pin")
    p.add_argument("--size", type=int)
    p.add_argument("--out", type=Path)
    a = p.parse_args()
    audit_source()
    if a.mode == "freeze":
        freeze(a)
    elif a.mode == "baseline":
        baseline(a)
    else:
        print("Original independently authored owned fixture source hashes verified.")


if __name__ == "__main__":
    main()
