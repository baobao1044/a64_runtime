"""Freeze and verify an independent, compiler-generated owned DEX-only test container."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import zipfile

HERE = Path(__file__).resolve().parent
TEST_SOURCE = "1b91f2e97339c46877e8f4beea67f931b4792360"
COMPILER_SOURCE = "450303eb079b387f0aeb8a39a47eb3fed7734ac0"
RUNTIME_SOURCE = "4411726bf7c7e4e2039bf1be18f253617878511f"
EXPECTED = "14119469778|-11650333998|-14|3:1234567890|-3:1234567890|-12"
ARCHIVE = "owned-wide-dex.zip"


def require(ok, why):
    if not ok:
        raise SystemExit(why)


def git(*args):
    return subprocess.check_output(["git", *args], text=True, timeout=10).strip()


def hash_source():
    return {name: sha256((HERE / name).read_bytes()).hexdigest()
            for name in ("WideActivity.java", "AndroidManifest.xml")}


def compiler_relay(disassembly):
    method = re.search(r"(?m)^\s*name\s*:\s*'relay'\s*$", disassembly)
    require(method is not None, "DEX compiler did not emit the owned relay")
    body = disassembly[method.end():]
    next_method = re.search(r"(?m)^\s*#\d+\s*:\s*\(in ", body)
    if next_method:
        body = body[:next_method.start()]
    require(re.search(r"(?m)^\s*type\s*:\s*'\(II\)J'\s*$", body) is not None,
            "DEX compiler did not keep the exact owned wide signature")
    ops = [(int(pc, 16), mnemonic) for pc, mnemonic in re.findall(
        r"\|\s*([0-9a-fA-F]{4,8}):\s*([\w/-]+)", body
    )]
    choices = {"invoke-static", "invoke-static/range", "move-result-wide", "return-wide"}
    selected = [(pc, op) for pc, op in ops if op in choices]
    require(len(selected) == 3 and selected[0][1] in {"invoke-static", "invoke-static/range"}
            and selected[1][1] == "move-result-wide" and selected[2][1] == "return-wide"
            and selected[1][0] == selected[0][0] + 3 and selected[2][0] == selected[1][0] + 1,
            "compiler relay lacks invoke, immediate paired result and wide return")
    return dict(selected_ops=selected, return_pc=selected[2][0])


def freeze(args):
    dex = args.dex.read_bytes()
    require(len(dex) <= 64 * 1024 and re.match(rb"dex\n\d{3}\0", dex) is not None,
            "expected one small, ordinary SDK DEX")
    with zipfile.ZipFile(args.linked) as z:
        xml = z.read("AndroidManifest.xml")
    require(0 < len(xml) <= 16 * 1024, "unexpected compiled manifest size")
    relay = compiler_relay(args.disassembly.read_text(encoding="utf-8"))
    args.out.mkdir()
    archive = args.out / ARCHIVE
    # This clean, deterministic test-only archive is not signed or installable evidence.
    with zipfile.ZipFile(archive, "x") as z:
        z.writestr(zipfile.ZipInfo("AndroidManifest.xml"), xml)
        z.writestr(zipfile.ZipInfo("classes.dex"), dex)
    pin = sha256(archive.read_bytes()).hexdigest()
    proof = {
        "source_commit": git("rev-parse", "HEAD"), "source_sha256": hash_source(),
        "compiler": "preinstalled JDK17 and Android SDK Build Tools 35.0.0 D8/AAPT2/dexdump",
        "sdk": 35, "archive_sha256": pin, "dex_sha256": sha256(dex).hexdigest(),
        "manifest_sha256": sha256(xml).hexdigest(), "relay": relay,
        "signed": False, "contains_native_code": False,
    }
    (args.out / "compiler-provenance.json").write_text(json.dumps(proof, indent=2) + "\n", encoding="utf-8")
    print("WAVE67_FREEZE", json.dumps(proof))
    if os.environ.get("GITHUB_OUTPUT"):
        with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as out:
            print("sha256=" + pin, file=out)


def verify(args):
    require(not git("diff", "--name-only", RUNTIME_SOURCE, "HEAD", "--", "src",
                    "runtime_frontend", "Cargo.toml", "Cargo.lock")
            and git("merge-base", TEST_SOURCE, "HEAD") == TEST_SOURCE
            and not git("status", "--porcelain", "--untracked-files=no"),
            "unexpected runtime or source changes")
    proof = json.loads((args.frozen / "compiler-provenance.json").read_text(encoding="utf-8"))
    require(proof["source_commit"] == COMPILER_SOURCE
            and git("merge-base", COMPILER_SOURCE, "HEAD") == COMPILER_SOURCE
            and not proof["signed"] and not proof["contains_native_code"], "unexpected DEX source provenance")
    # The original hosted Windows checkout used CRLF. Derive only that exact
    # original representation from the pinned Git blobs, while requiring both
    # current source files to match their committed source without other changes.
    origin_source = {}
    for name in ("WideActivity.java", "AndroidManifest.xml"):
        pinned = subprocess.check_output(
            ["git", "show", f"{COMPILER_SOURCE}:fixtures/owned_dex_wide/{name}"], timeout=10
        )
        current = (HERE / name).read_bytes()
        windows_source = pinned.replace(b"\n", b"\r\n")
        require(current in (pinned, windows_source), "owned DEX compiler source changed")
        origin_source[name] = sha256(windows_source).hexdigest()
    require(origin_source == proof["source_sha256"], "original compiler source hash differs")
    archive = (args.frozen / ARCHIVE).resolve()
    require(re.fullmatch(r"[a-f0-9]{64}", args.pin) and proof["archive_sha256"] == args.pin
            and archive.stat().st_size <= 100 * 1024 and sha256(archive.read_bytes()).hexdigest() == args.pin,
            "compiled component archive differs from its preregistered pin")
    with zipfile.ZipFile(archive) as z:
        require(z.namelist() == ["AndroidManifest.xml", "classes.dex"] and z.testzip() is None
                and sha256(z.read("classes.dex")).hexdigest() == proof["dex_sha256"]
                and sha256(z.read("AndroidManifest.xml")).hexdigest() == proof["manifest_sha256"],
                "component members do not match the compiler evidence")
    env = dict(os.environ, A64_WAVE67_DALVIK_COMPONENT=str(archive),
               A64_WAVE67_RELAY_PC=str(proof["relay"]["return_pc"]))
    result = subprocess.run(["cargo", "+1.100.1-" + args.triple, "test", "--offline", "--locked", "--release",
                             "--test", "owned_dex_wide", "compiled_owned_wide_result",
                             "--", "--exact", "--ignored", "--nocapture", "--color", "never"],
                            text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env, timeout=800)
    args.out.mkdir(parents=True, exist_ok=True)
    safe_output = result.stdout.replace(str(archive), "<owned-dex-component>")
    (args.out / "dex-component-test.txt").write_text(safe_output, encoding="utf-8")
    unchanged = sha256(archive.read_bytes()).hexdigest() == args.pin
    success = result.returncode == 0 and unchanged and "test result: ok. 1 passed; 0 failed" in safe_output
    success = success and ("WAVE67_DALVIK text=" + EXPECTED in safe_output)
    success = success and "WAVE67_FUEL no output before return-wide, fresh same-byte replay passed" in safe_output
    value = {"separate_owned_compiler_component": proof, "dex_wide_passed": success,
             "source_runtime": RUNTIME_SOURCE, "test_commit": git("rev-parse", "HEAD"),
             "compiler_bytes_unchanged": unchanged, "compiler_source_eol": "CRLF, verified from pinned Git blobs",
             "observed_text": EXPECTED if success else None, "native_invocation_tested": False,
             "original_garden_activity_tested_here": False, "public_admission_changed": False}
    (args.out / "dex-component.json").write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")
    print(safe_output)
    require(success, "compiled owned wide-result component did not qualify")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    sub = cli.add_subparsers(dest="mode", required=True)
    p = sub.add_parser("freeze")
    for name in ("dex", "linked", "disassembly", "out"):
        p.add_argument("--" + name, type=Path, required=True)
    p = sub.add_parser("verify")
    for name in ("frozen", "out"):
        p.add_argument("--" + name, type=Path, required=True)
    p.add_argument("--pin", required=True)
    p.add_argument("--triple", choices=("x86_64-pc-windows-msvc", "x86_64-unknown-linux-gnu"), required=True)
    args = cli.parse_args()
    {"freeze": freeze, "verify": verify}[args.mode](args)


if __name__ == "__main__":
    main()
