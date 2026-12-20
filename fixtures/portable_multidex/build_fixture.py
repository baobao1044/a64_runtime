"""Build two reversed, first-party multidex layouts and a signed duplicate control."""
import argparse
import json
import os
from pathlib import Path
import runpy
import struct
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parent
PS = runpy.run_path(str(ROOT.parent / "private_service" / "build_fixture.py"))
UI, SIG, ARSC = PS["UI"], PS["SIG"], PS["ARSC"]
run, pin, sha, require, members = (PS[k] for k in ("run", "pin", "sha", "require", "members"))
PACKAGE = "com.example.fieldmultidex"
LOCAL = PACKAGE.replace(".", "/")
LAYOUTS = {"primary": ("activity", "model"), "secondary": ("model", "activity"),
           "duplicate": ("activity", "activity")}
CLASSES = {"activity": ("ReportScreen", "TripleBranch"),
           "model": ("Branch", "CounterBook", "RoutingMath")}
MANIFEST = "AndroidManifest.xml"
RESOURCES = "resources.arsc"
DEX_MEMBERS = ("classes.dex", "classes2.dex")


def pack(path, payload):
    with zipfile.ZipFile(path, "w", allowZip64=False) as apk:
        for name, data in payload.items():
            info = zipfile.ZipInfo(name)
            info.create_system = 0
            info.external_attr = 0x20
            size = -(apk.fp.tell() + 30 + len(name)) % 4
            if size:
                info.extra = struct.pack("<HH", 0xa11e, size) + bytes(size)
            apk.writestr(info, data, zipfile.ZIP_STORED)


def build(args, work):
    work.mkdir()
    compiled = work/"classes"
    compiled.mkdir()
    run(args.javac, "--release", 8, "-g:none", "-encoding", "UTF-8", "-cp",
        args.android_jar, "-d", compiled, *sorted((ROOT/"src").glob("*.java")))
    class_paths = {group: [compiled/LOCAL/f"{c}.class" for c in names]
                   for group, names in CLASSES.items()}
    require(set(compiled.rglob("*.class")) == {p for group in class_paths.values() for p in group},
            "unexpected javac output membership")
    # Build a classpath-only archive for each unit. It is not D8 program input.
    jars = {}
    for group, paths in class_paths.items():
        jar = work/f"{group}-classpath.jar"
        jars[group] = jar
        with zipfile.ZipFile(jar, "w", allowZip64=False) as z:
            for p in paths:
                z.write(p, p.relative_to(compiled).as_posix())
    dex = {}
    for group, other in (("activity", "model"), ("model", "activity")):
        out = work/group
        out.mkdir()
        run(args.java, "-cp", args.d8, "com.android.tools.r8.D8", "--release", "--min-api", 21,
            "--lib", args.android_jar, "--classpath", jars[other], "--output", out, *class_paths[group])
        require({p.name for p in out.iterdir()} == {DEX_MEMBERS[0]}, "unexpected D8 output membership")
        dex[group] = (out/DEX_MEMBERS[0]).read_bytes()

    linked = work/"linked.apk"
    run(args.aapt2, "link", "-o", linked, "-I", args.android_jar, "--manifest", ROOT/MANIFEST)
    original = members(linked)
    require(set(original) == {MANIFEST, RESOURCES}, "unexpected AAPT2 link membership")
    archives = {}
    for label, (first, second) in LAYOUTS.items():
        path = work/f"portable-multidex-{label}.apk"
        pack(path, {MANIFEST: original[MANIFEST], DEX_MEMBERS[0]: dex[first],
                    DEX_MEMBERS[1]: dex[second], RESOURCES: original[RESOURCES]})
        archives[label] = path
    return archives, dex, compiled


def launcher(a, apk):
    dump = run(a.aapt2, "dump", "xmltree", "--file", MANIFEST, apk)
    require(f'package="{PACKAGE}"' in dump and dump.count("E: activity ") == 1
            and all(s in dump for s in ('name(0x01010003)=".ReportScreen"',
                                        "exported(0x01010010)=true",
                                        "android.intent.action.MAIN",
                                        "android.intent.category.LAUNCHER"))
            and all("E: "+name not in dump for name in (
                "uses-permission", "service", "provider", "receiver", "instrumentation")),
            "unexpected extracted launcher or manifest membership")
    return dump + "\n"


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for name in ("jdk", "d8", "aapt2", "android-jar", "apksig", "out", "compare"):
        ap.add_argument("--"+name, type=lambda p: Path(p).resolve(), required=name!="compare")
    a = ap.parse_args()
    require(a.out.is_dir(), "--out must already exist")
    for name in ("java", "javac", "keytool"):
        setattr(a, name, a.jdk/f"bin/{name}.exe")
    pins = {"d8": UI["D8_SHA"], "aapt2": ARSC["AAPT2_SHA"],
            "android_jar": ARSC["ANDROID_JAR_SHA"], "apksig": SIG["JAR_SHA256"]}
    for n,digest in pins.items():
        pin(getattr(a,n), digest)
    inspect = runpy.run_path(str(ROOT/"inspect_dex.py"))["inspect"]
    with tempfile.TemporaryDirectory(prefix="portable-multidex-", dir=a.out) as temp:
        work = Path(temp)
        fixtures, dex, java = build(a, work/"build-one")
        repeats, dex_repeat, _ = build(a, work/"build-two")
        require(dex == dex_repeat, "non-reproducible compiled DEX")
        payloads = {label: path.read_bytes() for label, path in fixtures.items()}
        for label, path in fixtures.items():
            require(payloads[label] == repeats[label].read_bytes(), "non-reproducible unsigned APK")
            if a.compare:
                require(payloads[label] == (a.compare/path.name).read_bytes(),
                        "reference APK differs")

        outputs = {}
        for group, blob in dex.items():
            listing = inspect(blob)
            expected = {f"L{LOCAL}/{n};" for n in CLASSES[group]}
            names = {line.split()[1] for line in listing.splitlines() if line.startswith("class ")}
            require(names == expected, f"{group} D8 program membership does not match explicit inputs")
            outputs[f"{group}-classes-dex.txt"] = listing.encode()
        primary = members(fixtures["primary"])
        secondary = members(fixtures["secondary"])
        negative = members(fixtures["duplicate"])
        require(primary[DEX_MEMBERS[0]] == secondary[DEX_MEMBERS[1]]
                and primary[DEX_MEMBERS[1]] == secondary[DEX_MEMBERS[0]]
                and primary[DEX_MEMBERS[0]] != primary[DEX_MEMBERS[1]]
                and negative[DEX_MEMBERS[0]] == negative[DEX_MEMBERS[1]] == primary[DEX_MEMBERS[0]]
                and primary[MANIFEST] == secondary[MANIFEST] == negative[MANIFEST]
                and primary[RESOURCES] == secondary[RESOURCES] == negative[RESOURCES],
                "package layout proof mismatch")

        oracle = work/"oracle"
        oracle.mkdir()
        run(a.javac, "--release", 8, "-g:none", "-cp", java, "-d", oracle,
            *sorted((ROOT/"oracle").rglob("*.java")))
        result = run(a.java, "-cp", f"{oracle}{os.pathsep}{java}", "VerifyMultidex")
        outputs["jvm-oracle.txt"] = (result+"\n").encode()

        verifier = work/"signer"
        verifier.mkdir()
        run(a.javac, "--release", 8, "-g:none", "-cp", a.apksig, "-d", verifier,
            UI["SIG_ROOT"]/"ApksigFixture.java")
        signing = [a.java, "-cp", f"{verifier}{os.pathsep}{a.apksig}", "ApksigFixture"]
        key = work/"fixture-only.p12"
        run(a.keytool, "-genkeypair", "-keyalg", "RSA", "-keysize", 2048, "-sigalg", "SHA256withRSA",
            "-storetype", "PKCS12", "-storepass", "fixture-only", "-keypass", "fixture-only",
            "-dname", "CN=Owned Portable Multidex Fixtures", "-validity", 365, "-alias", "fixture",
            "-keystore", key, "-noprompt")
        report = {
            "scope": "Verified archive/DEX and stub-only OpenJDK lifecycle, no Android install/execution",
            "java": run(a.javac,"-version"),
            "d8": run(a.java,"-cp",a.d8,"com.android.tools.r8.D8","--version"),
            "aapt2": run(a.aapt2,"version"),
            "tool_sha256": pins,
            "compiled_units": {k: {"sha256":sha(v), "defines":[f"L{LOCAL}/{c};" for c in CLASSES[k]]}
                               for k,v in dex.items()},
            "variants": {},
        }
        manifest_oracle = launcher(a, fixtures["primary"])
        outputs["dump-xmltree.txt"] = manifest_oracle.encode()
        for label, unsigned in fixtures.items():
            signed = work/f"portable-multidex-{label}-v2.apk"
            run(*signing, "sign", key, unsigned, signed)
            raw = signed.read_bytes()
            independently_verified = run(*signing, "verify", signed)
            cert = SIG["check_v2_block"](raw)["signer_cert_der_sha256"]
            require(independently_verified == f"v2-only rsa2048 cert_sha256={cert} warnings=0"
                    and members(signed) == members(unsigned)
                    and launcher(a,signed) == launcher(a,unsigned) == manifest_oracle,
                    "payload or signature oracle mismatch")
            outputs[unsigned.name], outputs[signed.name] = payloads[label], raw
            report["variants"][label] = {
                "layout": dict(zip(DEX_MEMBERS, LAYOUTS[label])),
                "intentional_duplicate_control": label=="duplicate",
                "apk_sha256": {unsigned.name: sha(payloads[label]), signed.name:sha(raw)},
                "payload_sha256": {n:sha(data) for n,data in members(signed).items()},
                "verified_api_first_last": [24,27],
                "apksig": independently_verified,
            }
        outputs["provenance.json"] = (json.dumps(report,indent=2)+"\n").encode()
        for name, blob in outputs.items():
            target = a.out/name
            require(not target.exists() or target.read_bytes() == blob,
                    f"will not replace {target.name}")
        for name, blob in outputs.items():
            (a.out/name).write_bytes(blob)
        print(json.dumps(report,indent=2))


if __name__ == "__main__":
    main()
