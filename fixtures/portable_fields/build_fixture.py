"""Build and independently verify two first-party Java 7P field fixtures offline."""
import argparse
import json
import os
from pathlib import Path
import runpy
import tempfile

ROOT = Path(__file__).resolve().parent
PS = runpy.run_path(str(ROOT.parent / "private_service" / "build_fixture.py"))
UI, SIG, ARSC = PS["UI"], PS["SIG"], PS["ARSC"]
run, pin, sha, require, members = (PS[k] for k in ("run", "pin", "sha", "require", "members"))
VARIANTS = ("alpha", "activity")


def build(args, work, variant):
    work.mkdir()
    classes, dex, linked = work / "classes", work / "dex", work / "linked.apk"
    for p in (classes, dex):
        p.mkdir()
    src = ROOT / variant
    run(args.aapt2, "link", "-o", linked, "-I", args.android_jar, "--manifest", src / "AndroidManifest.xml")
    run(args.javac, "--release", 8, "-g:none", "-encoding", "UTF-8",
        "-cp", args.android_jar, "-d", classes, *sorted((src / "src").glob("*.java")))
    inputs = sorted(classes.rglob("*.class"))
    require(len(inputs) == (3 if variant == "alpha" else 4), "unexpected class set")
    run(args.java, "-cp", args.d8, "com.android.tools.r8.D8", "--release", "--min-api", 21,
        "--lib", args.android_jar, "--output", dex, *inputs)
    original = members(linked)
    require(set(original) == {"AndroidManifest.xml", "resources.arsc"}, "unexpected linked members")
    unsigned = work / f"portable-fields-{variant}.apk"
    UI["pack"](unsigned, (original["AndroidManifest.xml"], (dex/"classes.dex").read_bytes(),
                          original["resources.arsc"]))
    return unsigned, classes


def manifest(args, apk, variant):
    xml = run(args.aapt2, "dump", "xmltree", "--file", "AndroidManifest.xml", apk)
    package = "com.example.fieldalpha" if variant == "alpha" else "com.example.fieldlifecycle"
    require(f'package="{package}"' in xml
            and all("E: "+tag not in xml for tag in ("uses-permission", "service",
                                                    "provider", "receiver", "instrumentation")),
            "unexpected application manifest profile")
    if variant == "alpha":
        require("E: activity" not in xml, "pure Java fixture declares an activity")
    else:
        require(xml.count("E: activity ") == 1 and all(s in xml for s in (
            'name(0x01010003)=".LedgerScreen"',
            'exported(0x01010010)=true',
            "android.intent.action.MAIN", "android.intent.category.LAUNCHER")),
            "AAPT2 launcher profile mismatch")
    return xml + "\n"


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for name in ("jdk", "d8", "aapt2", "android-jar", "apksig", "out", "compare"):
        ap.add_argument("--"+name, type=lambda p: Path(p).resolve(), required=name!="compare")
    a = ap.parse_args()
    require(a.out.is_dir(), "--out must exist")
    for name in ("java", "javac", "keytool"):
        setattr(a, name, a.jdk / f"bin/{name}.exe")
    tools = {"d8": UI["D8_SHA"], "aapt2": ARSC["AAPT2_SHA"], "android_jar": ARSC["ANDROID_JAR_SHA"],
             "apksig": SIG["JAR_SHA256"]}
    for name, digest in tools.items():
        pin(getattr(a,name), digest)
    inspect = runpy.run_path(str(ROOT/"inspect_dex.py"))["inspect"]
    with tempfile.TemporaryDirectory(prefix="portable-fields-", dir=a.out) as tmp:
        work = Path(tmp)
        built = {}
        for variant in VARIANTS:
            unsigned, classes = build(a, work/f"{variant}-first", variant)
            repeat, _ = build(a, work/f"{variant}-second", variant)
            require(unsigned.read_bytes() == repeat.read_bytes(), "non-reproducible unsigned archive")
            if a.compare:
                require(unsigned.read_bytes() == (a.compare/unsigned.name).read_bytes(),
                        "reference unsigned archive differs")
            built[variant] = (unsigned, classes)

        signer_dir = work/"signer"
        signer_dir.mkdir()
        run(a.javac, "--release", 8, "-g:none", "-cp", a.apksig,
            "-d", signer_dir, UI["SIG_ROOT"]/"ApksigFixture.java")
        signer = [a.java, "-cp", f"{signer_dir}{os.pathsep}{a.apksig}", "ApksigFixture"]
        key = work/"test-only.p12"
        run(a.keytool, "-genkeypair", "-keyalg", "RSA", "-keysize", 2048, "-sigalg", "SHA256withRSA",
            "-storetype", "PKCS12", "-storepass", "fixture-only", "-keypass", "fixture-only",
            "-dname", "CN=Owned Portable Fields Fixtures", "-validity", 365, "-alias", "fixture",
            "-keystore", key, "-noprompt")

        oracle_root = work/"oracle"
        oracle_root.mkdir()
        guest_jars = os.pathsep.join(str(b[1]) for b in built.values())
        oracle_sources = sorted((ROOT/"oracle").rglob("*.java"))
        run(a.javac, "--release", 8, "-g:none", "-cp", guest_jars,
            "-d", oracle_root, *oracle_sources)
        oracle = run(a.java, "-cp", f"{oracle_root}{os.pathsep}{guest_jars}", "VerifyFields")
        outputs = {"jvm-oracle.txt": (oracle + "\n").encode()}
        report = {
            "scope": "AAPT2/D8, apksig and independent JVM oracle (test-only stubs for the Activity); no Android installation or APK execution",
            "javac": run(a.javac,"-version"),
            "d8": run(a.java,"-cp",a.d8,"com.android.tools.r8.D8","--version"),
            "aapt2": run(a.aapt2,"version"),
            "tool_sha256": tools,
            "variants": {},
        }
        for variant, (unsigned, _) in built.items():
            signed = work/f"portable-fields-{variant}-v2.apk"
            run(*signer, "sign", key, unsigned, signed)
            signature = run(*signer, "verify", signed)
            signer_sha = SIG["check_v2_block"](signed.read_bytes())["signer_cert_der_sha256"]
            xml = manifest(a, unsigned, variant)
            files = members(unsigned)
            require(members(signed) == files and manifest(a,signed,variant) == xml,
                    "signed APK payload or manifest changed")
            require(signature == f"v2-only rsa2048 cert_sha256={signer_sha} warnings=0",
                    "wrong independent apksig result")
            raw_unsigned, raw_signed = unsigned.read_bytes(), signed.read_bytes()
            outputs.update({
                unsigned.name: raw_unsigned,
                signed.name: raw_signed,
                f"{variant}-classes-dex.txt": inspect(files["classes.dex"]).encode(),
                f"{variant}-dump-xmltree.txt": xml.encode(),
            })
            report["variants"][variant] = {
                "apk_sha256": {unsigned.name: sha(raw_unsigned), signed.name: sha(raw_signed)},
                "payload_sha256": {n: sha(data) for n,data in files.items()},
                "verified_api_first_last": [24,27],
                "apksig": signature,
            }
        outputs["provenance.json"] = (json.dumps(report,indent=2)+"\n").encode()
        for name, data in outputs.items():
            path = a.out/name
            require(not path.exists() or path.read_bytes() == data, f"will not replace {path.name}")
        for name, data in outputs.items():
            (a.out/name).write_bytes(data)
        print(json.dumps(report,indent=2))


if __name__ == "__main__":
    main()
