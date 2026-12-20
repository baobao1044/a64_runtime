"""Build two forms of the owned Binder Activity APK with existing pinned tools."""

import argparse
import json
import os
from pathlib import Path
import re
import runpy
import tempfile


ROOT = Path(__file__).resolve().parent
PS = runpy.run_path(str(ROOT.parent / "private_service" / "build_fixture.py"))
UI, SIG, ARSC = PS["UI"], PS["SIG"], PS["ARSC"]
run, pin, sha, require, members = (PS[k] for k in ("run", "pin", "sha", "require", "members"))
PKG = "com.example.binderactivity"
MANIFEST = "AndroidManifest.xml"
UNSIGNED = "binder-activity.apk"
SIGNED = "binder-activity-v2.apk"


def build(a, work):
    work.mkdir()
    classes, dexout = work / "classes", work / "dex"
    for p in (classes, dexout):
        p.mkdir()
    linked = work / "linked.apk"
    run(a.aapt2, "link", "-o", linked, "-I", a.android_jar,
        "--manifest", "src/AndroidManifest.xml", cwd=ROOT)
    run(a.javac, "--release", 8, "-g:none", "-encoding", "UTF-8", "-cp", a.android_jar,
        "-d", classes, *sorted((ROOT / "src").glob("*.java")))
    inputs = sorted(classes.rglob("*.class"))
    require([p.stem for p in inputs] == ["EchoBinder", "EchoConnection", "EchoService", "MainActivity"],
            "javac output class set differs")
    run(a.java, "-cp", a.d8, "com.android.tools.r8.D8", "--release", "--min-api", 21,
        "--lib", a.android_jar, "--output", dexout, *inputs)
    original = members(linked)
    require(set(original) == {MANIFEST, "resources.arsc"}, "unexpected AAPT2 output")
    unsigned = work / UNSIGNED
    UI["pack"](unsigned, (original[MANIFEST], (dexout / "classes.dex").read_bytes(),
                          original["resources.arsc"]))
    return unsigned


def check_xml(a, path):
    text = run(a.aapt2, "dump", "xmltree", "--file", MANIFEST, path)
    lines = text.splitlines()
    require(text.count("E: service ") == 1 and text.count("E: activity ") == 1
            and "E: uses-permission" not in text and f'A: package="{PKG}"' in lines[6],
            "unexpected AAPT2 component membership, permissions or package")
    require(re.search(r"(?m)^      E: application .+$", text), "expected unqualified application")
    launcher = re.search(r"(?m)^          E: activity .+\n((?:^ {12}.+\n)+)", text)
    service = re.search(r"(?m)^          E: service .+\n((?:^ {12}.+\n?)+)", text)
    require(launcher and all(s in launcher[1] for s in (
        'android:name(0x01010003)=".MainActivity"', "android:exported(0x01010010)=true",
        "android.intent.action.MAIN", "android.intent.category.LAUNCHER")),
        "public launcher declaration mismatch")
    require(service and all(s in service[1] for s in (
        'android:name(0x01010003)=".EchoService"', 'android:process(0x01010011)=":worker"',
        "android:exported(0x01010010)=false")) and "E: intent-filter" not in service[1],
        "private :worker service mismatch")
    return text + "\n"


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for arg in ("jdk", "d8", "aapt2", "android-jar", "apksig", "out", "compare"):
        ap.add_argument("--" + arg, type=lambda p: Path(p).resolve(), required=arg != "compare")
    a = ap.parse_args()
    require(a.out.is_dir(), "--out must be an existing directory")
    for name in ("java", "javac", "keytool"):
        setattr(a, name, a.jdk / f"bin/{name}.exe")
    tools = {"d8": UI["D8_SHA"], "aapt2": ARSC["AAPT2_SHA"], "android_jar": ARSC["ANDROID_JAR_SHA"],
             "apksig": SIG["JAR_SHA256"]}
    for name, digest in tools.items():
        pin(getattr(a, name), digest)
    with tempfile.TemporaryDirectory(prefix="binder-activity-", dir=a.out) as tmp:
        work = Path(tmp)
        first, second = (build(a, work / sub) for sub in ("first", "second"))
        unsigned = first.read_bytes()
        require(unsigned == second.read_bytes(), "two independent unsigned APK builds differ")
        if a.compare:
            require(unsigned == (a.compare / UNSIGNED).read_bytes(), "reference unsigned APK differs")
        files = members(first)
        xml = check_xml(a, first)
        dex = runpy.run_path(str(ROOT / "inspect_dex.py"))["inspect"](files["classes.dex"])

        run(a.javac, "--release", 8, "-g:none", "-cp", a.apksig, "-d", work,
            UI["SIG_ROOT"] / "ApksigFixture.java")
        sig = (a.java, "-cp", f"{work}{os.pathsep}{a.apksig}", "ApksigFixture")
        key, signed = work / "owned-binder-test-only.p12", work / SIGNED
        run(a.keytool, "-genkeypair", "-keyalg", "RSA", "-keysize", 2048, "-sigalg", "SHA256withRSA",
            "-storetype", "PKCS12", "-storepass", "fixture-only", "-keypass", "fixture-only",
            "-dname", "CN=Owned Binder Activity Fixture", "-validity", 365, "-alias", "fixture",
            "-keystore", key, "-noprompt")
        run(*sig, "sign", key, first, signed)
        verified = run(*sig, "verify", signed)
        signed_raw = signed.read_bytes()
        signer = SIG["check_v2_block"](signed_raw)["signer_cert_der_sha256"]
        require(verified == f"v2-only rsa2048 cert_sha256={signer} warnings=0"
                and members(signed) == files and check_xml(a, signed) == xml,
                "signed payload contents, manifest or signing evidence differs")
        report = {
            "scope": "owned fixture; static D8/AAPT2/apksig verification, no Android/IPC execution",
            "package": PKG,
            "service": f"{PKG}.EchoService", "process": ":worker", "exported": False,
            "transaction": {"token": f"{PKG}.IEcho", "code": 1, "request": 35,
                            "expected_reply_if_executed": 42},
            "javac": run(a.javac, "-version"),
            "d8": run(a.java, "-cp", a.d8, "com.android.tools.r8.D8", "--version"),
            "aapt2": run(a.aapt2, "version"),
            "tool_sha256": tools,
            "apk_sha256": {UNSIGNED: sha(unsigned), SIGNED: sha(signed_raw)},
            "payload_sha256": {n: sha(b) for n, b in files.items()},
            "reference_apksig_checked_api": [24, 27],
            "reference_apksig": verified,
        }
        outputs = {
            UNSIGNED: unsigned,
            SIGNED: signed_raw,
            "AndroidManifest.bin": files[MANIFEST],
            "dump-xmltree.txt": xml.encode("utf-8"),
            "classes-dex.txt": dex.encode("utf-8"),
            "provenance.json": (json.dumps(report, indent=2) + "\n").encode("utf-8"),
        }
        for n, b in outputs.items():
            p = a.out / n
            require(not p.exists() or p.read_bytes() == b, f"will not replace {p.name}")
        for n, b in outputs.items():
            (a.out / n).write_bytes(b)
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
