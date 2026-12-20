"""Build or verify two signed, compile-real Button click variants with identical Java event semantics."""

import argparse
import json
import os
from pathlib import Path
import runpy
import shutil
import tempfile


ROOT = Path(__file__).resolve().parent
SIG = runpy.run_path(str(ROOT.parent / "signed_splits" / "build_fixture.py"))
ORIGINAL = runpy.run_path(str(ROOT.parent / "signed_click" / "build_fixture.py"))
DEX = runpy.run_path(str(ROOT / "build_dex.py"))
run, require, sha = (SIG[k] for k in ("run", "require", "sha"))
manifest, pack, verify = (ORIGINAL[k] for k in ("manifest", "pack", "verify"))
TAGS = ("A", "B")
APKS = tuple(f"click-general-{tag}.apk" for tag in TAGS)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--jdk", type=Path, required=True)
    ap.add_argument("--apksig", type=Path, required=True)
    ap.add_argument("--d8", type=Path, help="existing pinned D8 JAR; optional for archived APK verification")
    ap.add_argument("--out", type=Path, default=ROOT)
    ap.add_argument("--verify-only", action="store_true")
    a = ap.parse_args()
    jar = a.apksig.resolve()
    require(sha(jar.read_bytes()) == SIG["JAR_SHA256"], "unexpected apksig pin")
    if not a.verify_only:
        require(a.d8, "building requires the pinned D8 JAR")
        require(not any((a.out / n).exists() for n in (*APKS, "provenance.json")),
                "fixture archives already exist; choose another --out")
        a.out.mkdir(parents=True, exist_ok=True)
    jdk = a.jdk.resolve() / "bin"
    java, javac, keytool = (shutil.which(t, path=str(jdk)) for t in ("java", "javac", "keytool"))
    require(java and javac and (keytool or a.verify_only), "JDK tools unavailable")
    with tempfile.TemporaryDirectory(prefix="owned-signed-click-general-") as td:
        temp = Path(td)
        run([javac, "--release", "8", "-g:none", "-cp", jar, "-d", temp,
             ROOT.parent / "signed_splits/ApksigFixture.java"])
        oracle = [java, "-cp", f"{temp}{os.pathsep}{jar}", "ApksigFixture"]
        key = temp / "click-general-fixture.p12"
        if a.verify_only and not a.d8:
            compiled = {tag: ((a.out / f"classes-{tag}.dex").read_bytes(), DEX["EVENTS"]) for tag in TAGS}
            for raw, _ in compiled.values():
                DEX["check_dex"](raw)
        else:
            compiled = DEX["compile_variants"](javac, java, a.d8, temp / "java-d8")
            for tag, (dex, _) in compiled.items():
                standalone = a.out / f"classes-{tag}.dex"
                if standalone.exists():
                    require(dex == standalone.read_bytes(), "fresh D8 bytes differ from standalone")
        require(sha(compiled["A"][0]) == DEX["PIN_A"] and compiled["A"][0] != compiled["B"][0],
                "original and alternate DEX identity check failed")
        if not a.verify_only:
            run([keytool, "-genkeypair", "-keyalg", "RSA", "-keysize", "2048", "-sigalg", "SHA256withRSA",
                 "-storetype", "PKCS12", "-storepass", "fixture-only", "-keypass", "fixture-only",
                 "-dname", "CN=Owned APK Alternate Button Fixture", "-validity", "365", "-alias", "fixture",
                 "-keystore", key, "-noprompt"])
        records = {}
        for tag, name in zip(TAGS, APKS):
            dex, events = compiled[tag]
            payload = (manifest(), dex)
            target = (a.out if a.verify_only else temp) / name
            if not a.verify_only:
                unsigned = temp / f"unsigned-{name}"
                pack(unsigned, payload)
                run([*oracle, "sign", key, unsigned, target])
            records[name] = dict(verify(oracle, target, payload), jvm_event_oracle=events)
        require(len({r["signer_cert_der_sha256"] for r in records.values()}) == 1, "test signer mismatch")
        report = {"scope": "owned alternate D8 click layouts, no Android installation or host input",
                  "package": "com.example.clickfixture", "versionCode": 42, "apksig": "8.3.2",
                  "apksig_checked_api": [24, 27], "d8_sha256": DEX["STD"]["D8_SHA"],
                  "apksig_sha256": SIG["JAR_SHA256"], "archives": records}
        if a.verify_only:
            prior = json.loads((a.out / "provenance.json").read_text(encoding="utf-8-sig"))
            require(report == prior, "reference signature/payload changed")
        else:
            for tag, name in zip(TAGS, APKS):
                shutil.copyfile(temp / name, a.out / name)
                standalone = a.out / f"classes-{tag}.dex"
                if not standalone.exists():
                    standalone.write_bytes(compiled[tag][0])
            (a.out / "provenance.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
