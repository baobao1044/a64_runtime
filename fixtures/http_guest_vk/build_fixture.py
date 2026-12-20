"""Build or verify only the owned signed HTTP guest probe; does not run any network code."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import runpy
import shutil
import tempfile

ROOT = Path(__file__).resolve().parent
PACKAGE = "com.example.httpfixture"
VERSION = 42
CASES = (("http-permitted.apk", True), ("http-no-permission.apk", False))
SPLIT = ROOT.parent / "signed_splits"
SIG = runpy.run_path(str(SPLIT / "build_fixture.py"))
STD = runpy.run_path(str(ROOT.parent / "standard" / "build_fixture.py"))
DEX = runpy.run_path(str(ROOT.parent / "signed_loopback" / "build_dex.py"))
sha, require, run = (SIG[k] for k in ("sha", "require", "run"))


def load_seed_builder():
    source = ROOT.parent / "signed_loopback" / "build_fixture.py"
    spec = importlib.util.spec_from_file_location("project_http_axml_seed", source)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.PACKAGE = PACKAGE
    module.VERSION = VERSION
    return module


def compile_probe(java, javac, d8, temp):
    require(sha(d8.read_bytes()) == STD["D8_SHA"], "unexpected D8 pin")
    classes, dexout = temp / "classes", temp / "dexout"
    classes.mkdir()
    dexout.mkdir()
    run([javac, "--release", "8", "-g:none", "-d", classes, ROOT / "HttpProbe.java"])
    compiled = classes / "com/example/httpfixture/HttpProbe.class"
    run([java, "-cp", d8, "com.android.tools.r8.D8", "--release", "--min-api", "21",
         "--output", dexout, compiled])
    raw = (dexout / "classes.dex").read_bytes()
    DEX["check_dex"](raw)
    return raw


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jdk", type=Path, required=True)
    parser.add_argument("--apksig", type=Path, required=True)
    parser.add_argument("--d8", type=Path, help="pinned D8; required to build or independently recompile")
    parser.add_argument("--out", type=Path, default=ROOT)
    parser.add_argument("--verify-only", action="store_true")
    args = parser.parse_args()
    jar = args.apksig.resolve()
    require(sha(jar.read_bytes()) == SIG["JAR_SHA256"], "unexpected apksig pin")
    java, javac, keytool = (shutil.which(t, path=str(args.jdk.resolve() / "bin"))
                           for t in ("java", "javac", "keytool"))
    require(java and javac and (keytool or args.verify_only), "JDK tools unavailable")
    seed = load_seed_builder()
    artifacts = {"classes.dex", "provenance.json", *(name for name, _ in CASES)}
    if not args.verify_only:
        require(args.d8, "building requires the pinned D8 jar")
        require(not any((args.out / name).exists() for name in artifacts), "output already exists; use fresh --out")
        args.out.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="owned-http-guest-build-") as td:
        temp = Path(td)
        run([javac, "--release", "8", "-g:none", "-cp", jar, "-d", temp, SPLIT / "ApksigFixture.java"])
        oracle = [java, "-cp", f"{temp}{os.pathsep}{jar}", "ApksigFixture"]
        dex = ((args.out / "classes.dex").read_bytes() if args.verify_only and not args.d8
               else compile_probe(java, javac, args.d8.resolve(), temp))
        if args.verify_only:
            require(dex == (args.out / "classes.dex").read_bytes(), "standalone DEX differs from javac+D8")
        DEX["check_dex"](dex)
        if not args.verify_only:
            key = temp / "ephemeral.p12"
            run([keytool, "-genkeypair", "-keyalg", "RSA", "-keysize", "2048", "-sigalg", "SHA256withRSA",
                 "-storetype", "PKCS12", "-storepass", "fixture-only", "-keypass", "fixture-only",
                 "-dname", "CN=Owned HTTP Guest Smoke Fixture", "-validity", "365", "-alias", "fixture",
                 "-keystore", key, "-noprompt"])
        records = {}
        for name, permission in CASES:
            target = (args.out if args.verify_only else temp) / name
            payload = (seed.manifest(permission), dex)
            if not args.verify_only:
                unsigned = temp / f"unsigned-{name}"
                seed.pack(unsigned, payload)
                run([*oracle, "sign", key, unsigned, target])
            records[name] = dict(seed.verify(oracle, target, payload), declared_internet=permission)
        require(len({r["signer_cert_der_sha256"] for r in records.values()}) == 1, "fixture signers differ")
        report = {"scope": "compile-and-sign owned HTTP DEX only; neither guest nor socket executed",
                  "package": PACKAGE, "versionCode": VERSION, "d8": "8.3.37", "d8_sha256": STD["D8_SHA"],
                  "apksig": "8.3.2", "apksig_checked_api": [24, 27], "apksig_sha256": SIG["JAR_SHA256"],
                  "source_sha256": sha((ROOT / "HttpProbe.java").read_bytes()), "dex_sha256": sha(dex),
                  "archives": records}
        if args.verify_only:
            want = json.loads((args.out / "provenance.json").read_text(encoding="utf-8-sig"))
            require(report == want, "provenance changed")
        else:
            for name, _ in CASES:
                shutil.copyfile(temp / name, args.out / name)
            (args.out / "classes.dex").write_bytes(dex)
            (args.out / "provenance.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()