"""Freeze/measure one private owned DEX/native test; never used by product CLI."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import sys
import zipfile

HERE = Path(__file__).resolve().parent
BASE = "e5ca34cf40f2f956050c695e773326b91141be0d"
PREVIOUS = runpy.run_path(str(HERE.parent / "owned_dex_wide" / "component.py"))
GARDEN = runpy.run_path(str(HERE.parent / "garden_native_probe" / "verify.py"))
ARCHIVE = "owned-jlong-dex.zip"
TEST = "apk_exec_probe::owned_garden_jlong::original_garden_bridge_to_compiled_dex_wide_return"
EXPECTED = "35|10001100000|-14|2:1411165408|-1:-14|42"
OUTCOMES = [(2, 3, 35), (100000, 100000, 10001100000), (-5, 3, -14), (3, 3, 42)]
ROW = re.compile(r"WAVE68_NATIVE beans=(-?\d+) peas=(-?\d+) actual=(-?\d+) retired=(\d+) "
                 r"traps=(\d+) replay_native=(\d+) replay_interpreter=(\d+)")


def require(ok, why):
    if not ok:
        raise SystemExit(why)


def git(*args):
    return subprocess.check_output(["git", *args], text=True, timeout=10).strip()


def source_hashes():
    return {name: sha256((HERE / name).read_bytes()).hexdigest()
            for name in ("HarvestActivity.java", "AndroidManifest.xml")}


def freeze(args):
    dex = args.dex.read_bytes()
    require(len(dex) <= 64 * 1024 and re.match(rb"dex\n\d{3}\0", dex) is not None,
            "expected one small ordinary compiler-produced owned DEX")
    with zipfile.ZipFile(args.linked) as z:
        xml = z.read("AndroidManifest.xml")
    require(0 < len(xml) <= 16 * 1024, "unexpected compiled binary XML")
    disasm = args.disassembly.read_text(encoding="utf-8")
    relay = PREVIOUS["compiler_relay"](disasm)
    require(relay["selected_ops"] == [(0, "invoke-static"), (3, "move-result-wide"), (4, "return-wide")],
            "unexpected actual D8 relay callsite or opcode")
    call = re.search(r"(?m)\|\s*0000:\s*invoke-static\b[^\n]*HarvestActivity[^\n]*estimate:\(II\)J", disasm)
    decl = re.search(r"(?m)^\s*name\s*:\s*'estimate'\s*$", disasm)
    require(call is not None and decl is not None, "missing original JNI signature in owned D8 control")
    body = disasm[decl.end():]
    next_method = re.search(r"(?m)^\s*#\d+\s*:\s*\(in ", body)
    if next_method:
        body = body[:next_method.start()]
    require(re.search(r"(?m)^\s*type\s*:\s*'\(II\)J'\s*$", body)
            and re.search(r"(?m)^\s*access\s*:\s*0x010a\s", body),
            "expected exact private static native owned declaration")

    args.out.mkdir()
    path = args.out / ARCHIVE
    with zipfile.ZipFile(path, "x") as z:
        z.writestr(zipfile.ZipInfo("AndroidManifest.xml"), xml)
        z.writestr(zipfile.ZipInfo("classes.dex"), dex)
    archive = path.read_bytes()
    require(len(archive) <= 8192, "owned control exceeds bounded test input")
    proof = {"source_commit": git("rev-parse", "HEAD"), "source_sha256": source_hashes(),
             "compiler": "preinstalled hosted JDK17, Android SDK 35 Build Tools 35.0.0 D8/AAPT2/dexdump",
             "archive_sha256": sha256(archive).hexdigest(), "archive_bytes": len(archive),
             "dex_sha256": sha256(dex).hexdigest(), "dex_bytes": len(dex),
             "manifest_sha256": sha256(xml).hexdigest(), "relay": relay, "native_declaration": "(II)J",
             "native_access": "0x010a", "signed_control": False, "native_files_in_control": False}
    (args.out / "compiler-provenance.json").write_text(json.dumps(proof, indent=2) + "\n", encoding="utf-8")
    print("WAVE68_FREEZE", json.dumps(proof))
    if os.environ.get("GITHUB_OUTPUT"):
        with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as out:
            print("sha256=" + proof["archive_sha256"], file=out)


def verify(args):
    require(git("merge-base", BASE, "HEAD") == BASE
            and git("diff", "--name-only", BASE, "HEAD", "--", "src", "Cargo.toml",
                    "Cargo.lock", "runtime_frontend") == "src/apk_exec_probe.rs"
            and not git("status", "--porcelain", "--untracked-files=no"),
            "unexpected unrelated product source changes")
    diff = git("diff", "--unified=0", BASE, "HEAD", "--", "src/apk_exec_probe.rs").splitlines()
    require(sum(l.startswith("+") and not l.startswith("+++") for l in diff) == 32
            and not any(l.startswith("-") and not l.startswith("---") for l in diff),
            "only the independently reviewed additive unit-test hooks are expected")
    proof = json.loads((args.frozen / "compiler-provenance.json").read_text(encoding="utf-8"))
    require(git("merge-base", proof["source_commit"], "HEAD") == proof["source_commit"]
            and proof["source_sha256"] == source_hashes() and proof["native_declaration"] == "(II)J"
            and proof["native_access"] == "0x010a" and not proof["signed_control"]
            and not proof["native_files_in_control"], "frozen D8 control provenance mismatch")
    control = args.frozen / ARCHIVE
    require(control.stat().st_size == proof["archive_bytes"] <= 8192, "unbounded control input")
    control_bytes = control.read_bytes()
    require(re.fullmatch(r"[a-f0-9]{64}", args.pin) and args.pin == proof["archive_sha256"]
            and sha256(control_bytes).hexdigest() == args.pin, "control sha mismatch")
    with zipfile.ZipFile(control) as z:
        require(z.namelist() == ["AndroidManifest.xml", "classes.dex"] and z.testzip() is None
                and sha256(z.read("classes.dex")).hexdigest() == proof["dex_sha256"]
                and sha256(z.read("AndroidManifest.xml")).hexdigest() == proof["manifest_sha256"],
                "unexpected D8 control structure")
    apk, original, elf = GARDEN["verify"](args.garden)
    # Supply the verified bytes, not a path that could later be re-read.
    env = dict(os.environ, A64_WAVE68_TEST_ARCHIVE_HEX=control_bytes.hex(),
               A64_WAVE68_GARDEN_ELF_HEX=elf.hex())
    cargo = ["cargo", "+1.100.1-" + args.triple, "test", "--offline", "--locked",
             "--release", "--lib", TEST, "--", "--exact", "--ignored", "--nocapture", "--color", "never"]
    result = subprocess.run(cargo, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, timeout=850)
    args.out.mkdir(parents=True, exist_ok=True)
    transcript = result.stdout.replace(str(apk.resolve()), "<original-owned-apk>").replace(
        str(control.resolve()), "<owned-d8-control>")
    (args.out / "jni-wide-unit.txt").write_text(transcript, encoding="utf-8")
    rows = [list(map(int, m.groups())) for m in ROW.finditer(transcript)]
    windows = sys.platform == "win32"
    confirmed = (result.returncode == 0 and "test result: ok. 1 passed; 0 failed" in transcript
                 and [tuple(row[:3]) for row in rows] == OUTCOMES
                 and all(row[3:5] == [18, 0] and ((row[5] > 0 and row[6] == 0) if windows
                         else row[5:7] == [0, 18]) for row in rows)
                 and "WAVE68_DALVIK text=" + EXPECTED in transcript
                 and "WAVE68_FUEL partial_native=7" in transcript
                 and "WAVE68_DEFAULT same_compiled_bytes_refused_before_and_after=true" in transcript
                 and control_bytes == control.read_bytes()
                 and sha256(apk.read_bytes()).hexdigest() == original["apk_sha256"])
    receipt = {"test_commit": git("rev-parse", "HEAD"), "base": BASE,
               "toolchain": "1.100.1-" + args.triple, "native_capsule": original,
               "separate_d8_control": proof, "actual_test_only_dex_to_jni_wide": confirmed,
               "public_default_native_refusal_intact": confirmed,
               "first_bounded_call_no_value_or_preview": confirmed,
               "observed_text": EXPECTED if confirmed else None,
               "native_calls": [dict(zip(("beans", "peas", "actual_x0", "retired", "traps",
                                          "same_leaf_replay_jit", "same_leaf_replay_interpreter"), row))
                                for row in rows],
               "original_signed_garden_activity_ran": False, "no_java_library_load_tested": True}
    (args.out / "jni-wide-measurement.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    print(transcript)
    require(confirmed, "the private typed original JNI/compiled DEX wide link did not qualify")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    sub = cli.add_subparsers(dest="mode", required=True)
    p = sub.add_parser("freeze")
    for name in ("dex", "linked", "disassembly", "out"):
        p.add_argument("--" + name, type=Path, required=True)
    p = sub.add_parser("verify")
    for name in ("frozen", "garden", "out"):
        p.add_argument("--" + name, type=Path, required=True)
    p.add_argument("--pin", required=True)
    p.add_argument("--triple", choices=("x86_64-pc-windows-msvc", "x86_64-unknown-linux-gnu"), required=True)
    args = cli.parse_args()
    {"freeze": freeze, "verify": verify}[args.mode](args)


if __name__ == "__main__":
    main()
