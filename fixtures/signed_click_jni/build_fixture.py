"""Package/sign owned Button-to-JNI controls without installing or running any APK."""

import argparse
import json
import os
from pathlib import Path
import runpy
import shutil
import tempfile


ROOT = Path(__file__).resolve().parent
SIG = runpy.run_path(str(ROOT.parent / "signed_splits" / "build_fixture.py"))
CLICK = runpy.run_path(str(ROOT.parent / "signed_click" / "build_fixture.py"))
UI = runpy.run_path(str(ROOT.parent / "signed_ui_jni" / "build_fixture.py"))
DEX = runpy.run_path(str(ROOT / "build_dex.py"))
manifest, verify = CLICK["manifest"], UI["verify"]
NATIVE = UI["NATIVE"]
run, require, sha = (SIG[k] for k in ("run", "require", "sha"))
CASES = (("click-jni-42.apk", 42, "fixture-A"), ("click-jni-99.apk", 99, "fixture-A"),
         ("click-jni-wrong-signer.apk", 42, "fixture-B"))


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--jdk", type=Path, required=True)
    ap.add_argument("--apksig", type=Path, required=True)
    ap.add_argument("--d8", type=Path, help="pinned D8 JAR; optional for verifying existing archives")
    ap.add_argument("--out", type=Path, default=ROOT)
    ap.add_argument("--verify-only", action="store_true")
    a = ap.parse_args()
    jar = a.apksig.resolve()
    require(sha(jar.read_bytes()) == SIG["JAR_SHA256"], "unexpected apksig pin")
    if not a.verify_only:
        require(a.d8, "building requires the pinned D8 JAR")
        require(not any((a.out / name).exists() for name in [*(c[0] for c in CASES), "provenance.json"]),
                "fixture archives already exist; choose another --out")
        a.out.mkdir(parents=True, exist_ok=True)
    jdk = a.jdk.resolve() / "bin"
    java, javac, keytool = (shutil.which(t, path=str(jdk)) for t in ("java", "javac", "keytool"))
    require(java and javac and (keytool or a.verify_only), "JDK tools unavailable")
    standalone = a.out / "classes.dex"
    consumer = (ROOT.parent / "signed_jni_plt/libconsumer.so").read_bytes()
    pin = json.loads((ROOT.parent / "signed_jni_plt/provenance.json").read_text(encoding="utf-8-sig"))
    require(sha(consumer) == pin["archives"]["jni-plt-42.apk"]["payload_sha256"][UI["FILES"][2]],
            "not the exact previous owned JNI consumer")
    with tempfile.TemporaryDirectory(prefix="owned-signed-click-jni-") as td:
        temp = Path(td)
        run([javac, "--release", "8", "-g:none", "-cp", jar, "-d", temp,
             ROOT.parent / "signed_splits/ApksigFixture.java"])
        oracle = [java, "-cp", f"{temp}{os.pathsep}{jar}", "ApksigFixture"]
        if a.verify_only and not a.d8:
            dex = standalone.read_bytes()
            DEX["check_dex"](dex)
            events = DEX["ORACLES"]
        else:
            dex, events = DEX["compile_combined"](javac, java, a.d8, temp / "java-d8")
            if standalone.exists():
                require(dex == standalone.read_bytes(), "fresh javac/D8 bytes differ from standalone")
        if not a.verify_only:
            for tag in ("fixture-A", "fixture-B"):
                run([keytool, "-genkeypair", "-keyalg", "RSA", "-keysize", "2048", "-sigalg", "SHA256withRSA",
                     "-storetype", "PKCS12", "-storepass", "fixture-only", "-keypass", "fixture-only",
                     "-dname", f"CN=Owned Click JNI {tag}", "-validity", "365", "-alias", "fixture",
                     "-keystore", temp / f"{tag}.p12", "-noprompt"])
        records = {}
        for name, value, identity in CASES:
            target = (a.out if a.verify_only else temp) / name
            payload = (manifest(), dex, consumer, NATIVE["owned_elf"](f"libprovider{value}.so").read_bytes())
            if not a.verify_only:
                unsigned = temp / f"unsigned-{name}"
                NATIVE["pack"](unsigned, payload)
                run([*oracle, "sign", temp / f"{identity}.p12", unsigned, target])
            records[name] = dict(verify(oracle, target, payload), accepted_signer_test=identity == "fixture-A",
                                 provider_result=value, jvm_test_double_events=events[str(value)])
        first, other, negative = (records[name] for name, _, _ in CASES)
        require(first["signer_cert_der_sha256"] == other["signer_cert_der_sha256"] != negative["signer_cert_der_sha256"]
                and first["payload_sha256"] == negative["payload_sha256"],
                "expected independently valid foreign signer and exact 42 payload")
        require([name for name in UI["FILES"] if first["payload_sha256"][name] != other["payload_sha256"][name]] == [UI["FILES"][3]],
                "positive fixtures must differ only in provider payload")
        report = {"scope": "owned Button-to-JNI fixtures, JVM uses a nonpackaged Smoke test double",
                  "package": "com.example.clickfixture", "versionCode": 42, "apksig": "8.3.2",
                  "apksig_checked_api": [24, 27], "d8_sha256": DEX["STD"]["D8_SHA"],
                  "apksig_sha256": SIG["JAR_SHA256"], "archives": records}
        if a.verify_only:
            prior = json.loads((a.out / "provenance.json").read_text(encoding="utf-8-sig"))
            require(report == prior, "reference signature/payload changed")
        else:
            for name, _, _ in CASES:
                shutil.copyfile(temp / name, a.out / name)
            if not standalone.exists():
                standalone.write_bytes(dex)
            (a.out / "provenance.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
