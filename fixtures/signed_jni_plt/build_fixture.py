"""Build signed, owned JNI/PLT fixture APKs from javac, D8 and the original LLVM fixture."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import struct
import tempfile
import zipfile
import zlib


ROOT = Path(__file__).resolve().parent
PRIOR = ROOT.parent / "signed_splits"
ARM = ROOT.parent / "arm_function_import"
SIG = runpy.run_path(str(PRIOR / "build_fixture.py"))
STD = runpy.run_path(str(ROOT.parent / "standard" / "build_fixture.py"))
run, require, sha, signed_shape = (SIG[k] for k in ("run", "require", "sha", "check_v2_block"))
manifest = runpy.run_path(str(ROOT.parent / "split" / "build_fixture.py"))["manifest"]
PACKAGE, VERSION = "com.example.nativefixture", 42
manifest.__globals__["PACKAGE"] = PACKAGE
JNI = "Java_com_example_nativefixture_Smoke_nativeAnswer"
LEGACY = "call_imported_u32"
FILES = ["AndroidManifest.xml", "classes.dex", "lib/arm64-v8a/libconsumer.so", "lib/arm64-v8a/libprovider.so"]
CASES = (("jni-plt-42.apk", 42, JNI), ("jni-plt-99.apk", 99, JNI), ("jni-plt-wrong-symbol.apk", 42, LEGACY))
OWNED_LLVM_SHA256 = {
    "libconsumer.so": "9aa59f6544a36807ae9aacfa8b92c3563df6db4da8c3387965080871bbfb0f90",
    "libprovider42.so": "95ed15da481a4a01fbe425128b294f2bc444aa9a40b3117fd23f2134f678c5ec",
    "libprovider99.so": "4fa1e20a16b2cae4e2e699c158c48fca5a374b43ddb95b199ad78b170a2bb5e5",
}


def check_dex(raw):
    require(raw[:8] == b"dex\n035\0" and hashlib.sha1(raw[32:]).digest() == raw[12:32]
            and struct.unpack_from("<I", raw, 8)[0] == zlib.adler32(raw[12:])
            and struct.unpack_from("<I", raw, 96)[0] == 1, "unexpected D8 output")


def owned_elf(name):
    path = ARM / name
    require(sha(path.read_bytes()) == OWNED_LLVM_SHA256[name], "source ARM fixture hash mismatch")
    return path


def compile_owned(javac, java, d8, tmp):
    classes, dexdir = tmp / "javac", tmp / "d8"
    classes.mkdir()
    dexdir.mkdir()
    run([javac, "--release", "8", "-g:none", "-d", classes, ROOT / "Smoke.java"])
    run([java, "-cp", d8, "com.android.tools.r8.D8", "--release", "--min-api", "21", "--output", dexdir,
         classes / "com/example/nativefixture/Smoke.class"])
    dex = (dexdir / "classes.dex").read_bytes()
    check_dex(dex)
    source = (ARM / "consumer.S").read_text(encoding="ascii")
    require(source.count(LEGACY) == 5 and JNI not in source, "unexpected legacy consumer source")
    named = tmp / "consumer.S"
    named.write_text(source.replace(LEGACY, JNI), encoding="ascii")
    obj = tmp / "consumer.o"
    run(["llvm-mc", "-triple=aarch64-linux-android", "-filetype=obj", named, "-o", obj])
    lld = shutil.which("ld.lld") or shutil.which("ld.lld.exe") or "ld.lld"
    cmd = [lld, "-m", "aarch64linux", "-shared", "--build-id=none", "--hash-style=sysv", "--no-relax",
           "-z", "noexecstack", "-z", "norelro", "-z", "defs", "-soname", "libconsumer.so", obj, "--no-as-needed"]
    built = []
    for value in (42, 99):
        image = tmp / f"linked-consumer-{value}.so"
        run([*cmd, owned_elf(f"libprovider{value}.so"), "-o", image])
        built.append(image.read_bytes())
    require(built[0] == built[1], "consumer changed when linked against alternate provider")
    return dex, built[0]


def pack(path, payload):
    with zipfile.ZipFile(path, "w", allowZip64=False) as apk:
        for name, data in zip(FILES, payload):
            item = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            item.create_system, item.external_attr = 3, 0o100644 << 16
            apk.writestr(item, data, compress_type=zipfile.ZIP_STORED)


def inspect(oracle, path, value, entry, expected):
    raw = path.read_bytes()
    signature = signed_shape(raw)
    verified = run([*oracle, "verify", path])
    match = re.fullmatch(r"v2-only rsa2048 cert_sha256=([0-9a-f]{64}) warnings=0", verified)
    require(match and match[1] == signature["signer_cert_der_sha256"], "apksig signer mismatch")
    require(not path.with_suffix(path.suffix + ".idsig").exists(), "unexpected v4 sidecar")
    with zipfile.ZipFile(path) as z:
        require(z.namelist() == FILES and z.testzip() is None and
                all(i.compress_type == zipfile.ZIP_STORED for i in z.infolist()), "unexpected APK payload")
        contents = tuple(z.read(n) for n in FILES)
    if expected is not None:
        require(contents == expected, "signing altered payload")
    check_dex(contents[1])
    require(contents[0] == manifest(None, VERSION) and
            contents[3] == owned_elf(f"libprovider{value}.so").read_bytes(), "unexpected manifest/provider input")
    if entry == LEGACY:
        require(contents[2] == owned_elf("libconsumer.so").read_bytes(), "wrong negative control consumer")
    return (dict(signature, apk_sha256=sha(raw), bytes=len(raw), consumer_dynamic_export=entry,
                 result_required=value if entry == JNI else None,
                 must_reject_wrong_jni_symbol=entry != JNI, payload_sha256={n: sha(b) for n, b in zip(FILES, contents)},
                 reference_apksig=verified), contents)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--jdk", type=Path, required=True)
    ap.add_argument("--apksig", type=Path, required=True)
    ap.add_argument("--d8", type=Path, help="pinned official D8 8.3.37 JAR for building, not verification")
    ap.add_argument("--out", type=Path, default=ROOT)
    ap.add_argument("--verify-only", action="store_true")
    a = ap.parse_args()
    jar = a.apksig.resolve()
    require(sha(jar.read_bytes()) == SIG["JAR_SHA256"], "unexpected apksig pin")
    if not a.verify_only:
        require(a.d8 and sha(a.d8.read_bytes()) == STD["D8_SHA"], "unexpected D8 pin")
        require(not any((a.out / n).exists() for n in [*(c[0] for c in CASES), "libconsumer.so", "provenance.json"]),
                "fixture output exists; choose a new directory")
        a.out.mkdir(parents=True, exist_ok=True)
    jdk = a.jdk.resolve() / "bin"
    java, javac, keytool = (shutil.which(t, path=str(jdk)) for t in ("java", "javac", "keytool"))
    require(java and javac and (keytool or a.verify_only), "JDK tools unavailable")
    with tempfile.TemporaryDirectory(prefix="owned-jni-plt-") as temp:
        tmp = Path(temp)
        run([javac, "--release", "8", "-g:none", "-cp", jar, "-d", tmp, PRIOR / "ApksigFixture.java"])
        oracle = [java, "-cp", f"{tmp}{os.pathsep}{jar}", "ApksigFixture"]
        records, payloads = {}, []
        key = tmp / "signed-jni-fixture.p12"
        if not a.verify_only:
            dex, consumer = compile_owned(javac, java, a.d8.resolve(), tmp)
            run([keytool, "-genkeypair", "-keyalg", "RSA", "-keysize", "2048", "-sigalg", "SHA256withRSA",
                 "-storetype", "PKCS12", "-storepass", "fixture-only", "-keypass", "fixture-only",
                 "-dname", "CN=Owned APK JNI Import Fixture", "-validity", "365",
                 "-alias", "fixture", "-keystore", key, "-noprompt"])
        for name, value, entry in CASES:
            target = (a.out if a.verify_only else tmp) / name
            expected = None
            if not a.verify_only:
                expected = (manifest(None, VERSION), dex,
                            consumer if entry == JNI else owned_elf("libconsumer.so").read_bytes(),
                            owned_elf(f"libprovider{value}.so").read_bytes())
                unsigned = tmp / f"unsigned-{name}"
                pack(unsigned, expected)
                run([*oracle, "sign", key, unsigned, target])
            records[name], contents = inspect(oracle, target, value, entry, expected)
            payloads.append(contents)
        one, other, negative = payloads
        require(one[:3] == other[:3] and one[3] != other[3] and one[:2] == negative[:2]
                and one[2] != negative[2] and one[3] == negative[3], "variant isolation failed")
        require(len({r["signer_cert_der_sha256"] for r in records.values()}) == 1,
                "expected a common verified test signer")
        report = {"scope": "owned synthetic input, no APK launch or Android-wide JNI claim", "package": PACKAGE,
                  "versionCode": VERSION, "method": "Lcom/example/nativefixture/Smoke;->nativeAnswer(I)I",
                  "java_argument": 37, "apksig": "8.3.2", "apksig_checked_api_range": [24, 27],
                  "d8_sha256": STD["D8_SHA"], "apksig_sha256": SIG["JAR_SHA256"], "archives": records}
        if a.verify_only:
            prior = json.loads((a.out / "provenance.json").read_text(encoding="utf-8-sig"))
            require(prior == report, "reference fixture provenance changed")
            require((a.out / "libconsumer.so").read_bytes() == one[2], "standalone consumer differs from APK")
        else:
            for name, *_ in CASES:
                shutil.copyfile(tmp / name, a.out / name)
            (a.out / "libconsumer.so").write_bytes(one[2])
            (a.out / "provenance.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
