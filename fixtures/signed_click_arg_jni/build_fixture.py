"""Package/sign one click argument APK; no app installation or host/native Java invocation."""

import argparse
import json
import os
from pathlib import Path
import runpy
import shutil
import tempfile


ROOT = Path(__file__).resolve().parent
SIG = runpy.run_path(str(ROOT.parent / "signed_splits" / "build_fixture.py"))
BASE = runpy.run_path(str(ROOT.parent / "signed_click_jni" / "build_fixture.py"))
INPUTS = runpy.run_path(str(ROOT / "build_inputs.py"))
manifest, verify = BASE["manifest"], BASE["verify"]
NATIVE = BASE["NATIVE"]
run, require, sha = (SIG[k] for k in ("run", "require", "sha"))
NAME = "click-arg-jni.apk"


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--jdk", type=Path, required=True)
    ap.add_argument("--apksig", type=Path, required=True)
    ap.add_argument("--d8", type=Path, help="pinned D8 JAR; optional for verifying archived APK")
    ap.add_argument("--out", type=Path, default=ROOT)
    ap.add_argument("--verify-only", action="store_true")
    a = ap.parse_args()
    jar = a.apksig.resolve()
    require(sha(jar.read_bytes()) == SIG["JAR_SHA256"], "unexpected apksig pin")
    if not a.verify_only:
        require(a.d8, "building requires the pinned D8 JAR")
        require(not (a.out / NAME).exists() and not (a.out / "provenance.json").exists(),
                "fixture APK already exists; choose another --out")
        a.out.mkdir(parents=True, exist_ok=True)
    jdk = a.jdk.resolve() / "bin"
    java, javac, keytool = (shutil.which(t, path=str(jdk)) for t in ("java", "javac", "keytool"))
    require(java and javac and (keytool or a.verify_only), "JDK tools unavailable")
    standalone_dex, standalone_provider = a.out / "classes.dex", a.out / "libprovider.so"
    consumer = (ROOT.parent / "signed_jni_plt/libconsumer.so").read_bytes()
    record = json.loads((ROOT.parent / "signed_jni_plt/provenance.json").read_text(encoding="utf-8-sig"))
    require(sha(consumer) == record["archives"]["jni-plt-42.apk"]["payload_sha256"][BASE["UI"]["FILES"][2]],
            "not the exact previous owned JNI consumer")
    with tempfile.TemporaryDirectory(prefix="owned-signed-click-arg-jni-") as td:
        temp = Path(td)
        run([javac, "--release", "8", "-g:none", "-cp", jar, "-d", temp,
             ROOT.parent / "signed_splits/ApksigFixture.java"])
        oracle = [java, "-cp", f"{temp}{os.pathsep}{jar}", "ApksigFixture"]
        key = temp / "click-arg-fixture.p12"
        if a.verify_only and not a.d8:
            dex, provider, events = standalone_dex.read_bytes(), standalone_provider.read_bytes(), INPUTS["EVENTS"]
            INPUTS["check_dex"](dex)
            INPUTS["check_provider"](provider)
        else:
            dex, provider, events = INPUTS["compile_inputs"](javac, java, a.d8, temp / "inputs")
            for path, data in ((standalone_dex, dex), (standalone_provider, provider)):
                if path.exists():
                    require(data == path.read_bytes(), "fresh D8/ELF bytes differ from standalone")
        payload = (manifest(), dex, consumer, provider)
        output = (a.out if a.verify_only else temp) / NAME
        if not a.verify_only:
            run([keytool, "-genkeypair", "-keyalg", "RSA", "-keysize", "2048", "-sigalg", "SHA256withRSA",
                 "-storetype", "PKCS12", "-storepass", "fixture-only", "-keypass", "fixture-only",
                 "-dname", "CN=Owned Dynamic Click Argument Fixture", "-validity", "365", "-alias", "fixture",
                 "-keystore", key, "-noprompt"])
            unsigned = temp / "unsigned-click-arg.apk"
            NATIVE["pack"](unsigned, payload)
            run([*oracle, "sign", key, unsigned, output])
        checked = verify(oracle, output, payload)
        report = {"scope": "one owned Button-to-JNI arg fixture; host JVM uses a nonpackaged Smoke test double",
                  "package": "com.example.clickfixture", "versionCode": 42, "apksig": "8.3.2",
                  "apksig_checked_api": [24, 27], "d8_sha256": INPUTS["STD"]["D8_SHA"],
                  "apksig_sha256": SIG["JAR_SHA256"], "provider_words": [hex(w) for w in INPUTS["ARM_WORDS"]],
                  "jvm_test_double_events": events, "archives": {NAME: checked}}
        if a.verify_only:
            prior = json.loads((a.out / "provenance.json").read_text(encoding="utf-8-sig"))
            require(report == prior, "reference signature/payload changed")
        else:
            shutil.copyfile(output, a.out / NAME)
            for path, data in ((standalone_dex, dex), (standalone_provider, provider)):
                if not path.exists():
                    path.write_bytes(data)
            (a.out / "provenance.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
