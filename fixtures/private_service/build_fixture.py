"""Build and check the private Service fixture with cached, pinned tools only."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import tempfile
import zipfile
import zlib


ROOT = Path(__file__).resolve().parent
UI = runpy.run_path(str(ROOT.parent / "resource_ui" / "build_fixture.py"))
SIG, ARSC = UI["SIG"], UI["ARSC"]
run, pin, sha, require, unpack = (UI[k] for k in ("run", "pin", "sha256", "require", "unpack"))
PKG = "com.example.privateservice"
SERVICE = "Lcom/example/privateservice/EchoService;"
ACTIVITY = "Lcom/example/privateservice/MainActivity;"
MIX = SERVICE + "->mix(I)I"
BIND = SERVICE + "->onBind(Landroid/content/Intent;)Landroid/os/IBinder;"
MANIFEST = "AndroidManifest.xml"
UNSIGNED = "private-service.apk"
SIGNED = "private-service-v2.apk"


def dex_smoke(dex):
    """Extract only the known methods; this is not a generic DEX verifier."""
    require(dex[:8] == b"dex\n035\0" and unpack("I", dex, 32)[0] == len(dex)
            and dex[12:32] == hashlib.sha1(dex[32:]).digest()
            and unpack("I", dex, 8)[0] == zlib.adler32(dex[12:]), "corrupt or unexpected DEX")
    strings, types, protos, _, methods, classes = (
        unpack("II", dex, off) for off in range(56, 104, 8))

    def leb(p):
        value = 0
        for i in range(5):
            b = dex[p+i]
            value |= (b & 127) << (7*i)
            if b < 128:
                return value, p + i + 1
        raise ValueError("malformed fixture ULEB128")

    def at(table, index, stride):
        require(index < table[0], "bad DEX index")
        return table[1] + stride * index

    def string(i):
        n, p = leb(unpack("I", dex, at(strings, i, 4))[0])
        require(dex[p+n] == 0, "non-ASCII fixture DEX string")
        return dex[p:p+n].decode("ascii")

    def typ(i):
        return string(unpack("I", dex, at(types, i, 4))[0])

    def method(i):
        owner, proto, name = unpack("HHI", dex, at(methods, i, 8))
        _, ret, args = unpack("III", dex, at(protos, proto, 12))
        parameters = () if args == 0 else unpack(f"{unpack('I', dex, args)[0]}H", dex, args+4)
        return f"{typ(owner)}->{string(name)}({''.join(map(typ, parameters))}){typ(ret)}"

    hierarchy, decoded = {}, {}
    for i in range(classes[0]):
        cls, flags, parent, _, _, _, p, _ = unpack("8I", dex, at(classes, i, 32))
        require(flags == 0x11, "expected public final fixture subclass")
        hierarchy[typ(cls)] = typ(parent)
        counts = []
        for _ in range(4):
            n, p = leb(p)
            counts.append(n)
        require(counts[:2] == [0, 0], "unexpected DEX fields")
        for n in counts[2:]:
            mid = 0
            for _ in range(n):
                delta, p = leb(p)
                mid += delta
                access, p = leb(p)
                off, p = leb(p)
                r, ins, outs, tries, _, size = unpack("4H2I", dex, off)
                require(tries == 0 and method(mid) not in decoded, "unexpected DEX handlers or duplicate")
                decoded[method(mid)] = (access, r, ins, outs, unpack(f"{size}H", dex, off+16))

    require(hierarchy == {
        SERVICE: "Landroid/app/Service;",
        ACTIVITY: "Landroid/app/Activity;",
    } and set(decoded) == {SERVICE+"-><init>()V", ACTIVITY+"-><init>()V", MIX, BIND},
        "unexpected DEX class or method membership")
    report = []

    def describe(name, expected, description):
        flags, regs, ins, outs, words = decoded[name]
        require((flags, regs, ins, outs) == expected, f"unexpected DEX ABI: {name}")
        report.append(f"{name} (flags={flags:#x}, registers={regs}, ins={ins}, outs={outs})")
        for p, n, operation in description(words):
            report.append(f"  {p:04x}: {' '.join(f'{w:04x}' for w in words[p:p+n]):10s} {operation}")

    def init(words, parent):
        call, index, regs, ret = words
        require((call, regs, ret) == (0x1070, 0, 0x000e) and method(index) == parent + "-><init>()V",
                "unexpected constructor")
        return [(0, 3, f"invoke-direct {{v0}}, {method(index)}"), (3, 1, "return-void")]

    def mix(words):
        op, literal, ret = words
        require((op, literal, ret) == (0x00d8, 0x0700, 0x000f), "mix is not direct Int + 7")
        return [(0, 2, "add-int/lit8 v0, v0, #+7"), (2, 1, "return v0")]

    def bind(words):
        const, ret = words
        reg = const >> 8
        require(const & 0xff == 0x12 and reg < 2 and ret == ((reg << 8) | 0x11),
                "onBind must return null directly")
        return [(0, 1, f"const/4 v{reg}, #0"), (1, 1, f"return-object v{reg}")]

    for name, parent in hierarchy.items():
        describe(name + "-><init>()V", (0x10001, 1, 1, 1), lambda w: init(w, parent))
    describe(MIX, (0x09, 1, 1, 0), mix)
    describe(BIND, (0x01, 2, 2, 0), bind)
    return "\n".join(report) + "\n"


def members(apk):
    with zipfile.ZipFile(apk) as z:
        names = z.namelist()
        require(len(set(names)) == len(names) and z.testzip() is None, "duplicate ZIP entry or CRC mismatch")
        return {name: z.read(name) for name in names}


def build(a, work):
    work.mkdir()
    out_dex = work / "dex"
    out_dex.mkdir()
    linked = work / "linked.apk"
    classes = work / "classes"
    classes.mkdir()
    pkg = classes.joinpath(*PKG.split("."))
    run(a.aapt2, "link", "-o", linked, "-I", a.android_jar,
        "--manifest", "src/AndroidManifest.xml", cwd=ROOT)
    dex_inputs = [pkg / f"{name}.class" for name in ("EchoService", "MainActivity")]
    run(a.javac, "--release", 8, "-g:none", "-cp", a.android_jar, "-d", classes,
        ROOT / "src/EchoService.java", ROOT / "src/MainActivity.java")
    run(a.java, "-cp", a.d8, "com.android.tools.r8.D8", "--release", "--min-api", 21,
        "--lib", a.android_jar, "--output", out_dex, *dex_inputs)
    contents = members(linked)
    require(set(contents) in ({MANIFEST}, {MANIFEST, "resources.arsc"}),
            "unexpected linked AAPT2 members")
    dex = (out_dex / "classes.dex").read_bytes()
    unsigned = work / UNSIGNED
    if "resources.arsc" in contents:
        UI["pack"](unsigned, (contents[MANIFEST], dex, contents["resources.arsc"]))
    else:
        with zipfile.ZipFile(unsigned, "w", zipfile.ZIP_STORED, allowZip64=False) as apk:
            for name, data in ((MANIFEST, contents[MANIFEST]), ("classes.dex", dex)):
                i = zipfile.ZipInfo(name)
                i.create_system, i.external_attr = 0, 0x20
                apk.writestr(i, data)
    return unsigned


def manifest_oracle(a, apk):
    dump = run(a.aapt2, "dump", "xmltree", "--file", MANIFEST, apk)
    lines = dump.splitlines()
    services = [i for i, line in enumerate(lines) if line.strip().startswith("E: service ")]
    activities = [i for i, line in enumerate(lines) if line.strip().startswith("E: activity ")]
    require(len(services) == len(activities) == 1 and "E: uses-permission" not in dump,
            "expected one private service, one launcher, and no permissions")

    def node(i):
        indent = len(lines[i]) - len(lines[i].lstrip())
        j = next((j for j in range(i + 1, len(lines))
                  if len(lines[j]) - len(lines[j].lstrip()) <= indent), len(lines))
        return "\n".join(lines[i:j])

    service, activity = node(services[0]), node(activities[0])
    require(f'A: package="{PKG}"' in dump and re.search(r"^      E: application ", dump, re.M),
            "wrong manifest package or application")
    require(lines[services[0]].startswith("          E: service ")
            and 'android:name(0x01010003)=".EchoService"' in service
            and 'android:process(0x01010011)=":worker"' in service
            and 'android:exported(0x01010010)=false' in service
            and "E: intent-filter" not in service, f"unexpected AAPT2 service declaration: {service}")
    require('android:name(0x01010003)=".MainActivity"' in activity
            and 'android:exported(0x01010010)=true' in activity
            and "android.intent.action.MAIN" in activity and "android.intent.category.LAUNCHER" in activity,
            "unexpected AAPT2 launcher declaration")
    return dump + "\n"


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for arg in ("jdk", "d8", "aapt2", "android-jar", "apksig", "out", "compare"):
        ap.add_argument("--" + arg, type=lambda p: Path(p).resolve(), required=arg != "compare")
    a = ap.parse_args()
    require(a.out.is_dir(), "--out must be an existing directory")
    for name in ("java", "javac", "keytool"):
        setattr(a, name, a.jdk / f"bin/{name}.exe")
    pin(a.d8, UI["D8_SHA"])
    pin(a.aapt2, ARSC["AAPT2_SHA"])
    pin(a.android_jar, ARSC["ANDROID_JAR_SHA"])
    pin(a.apksig, SIG["JAR_SHA256"])
    with tempfile.TemporaryDirectory(prefix="private-service-", dir=a.out) as td:
        work = Path(td)
        first, second = (build(a, work / name) for name in ("first", "second"))
        unsigned = first.read_bytes()
        require(unsigned == second.read_bytes(), "unsigned build is not reproducible")
        if a.compare:
            require(unsigned == (a.compare / UNSIGNED).read_bytes(), "checked-in unsigned APK differs")
        payloads = members(first)
        oracle = manifest_oracle(a, first)
        disasm = dex_smoke(payloads["classes.dex"])

        run(a.javac, "--release", 8, "-g:none", "-cp", a.apksig, "-d", work,
            UI["SIG_ROOT"] / "ApksigFixture.java")
        signer = [a.java, "-cp", f"{work}{os.pathsep}{a.apksig}", "ApksigFixture"]
        key, signed = work / "fixture-only.p12", work / SIGNED
        run(a.keytool, "-genkeypair", "-keyalg", "RSA", "-keysize", 2048, "-sigalg", "SHA256withRSA",
            "-storetype", "PKCS12", "-storepass", "fixture-only", "-keypass", "fixture-only",
            "-dname", "CN=Owned Private Service Fixture", "-validity", 365, "-alias", "fixture",
            "-keystore", key, "-noprompt")
        run(*signer, "sign", key, first, signed)
        signature = SIG["check_v2_block"](signed.read_bytes())
        verified = run(*signer, "verify", signed)
        require(verified == ("v2-only rsa2048 cert_sha256="
                             + signature["signer_cert_der_sha256"] + " warnings=0")
                and members(signed) == payloads and manifest_oracle(a, signed) == oracle,
                "signer or signed member oracle mismatch")
        report = {
            "scope": "static manifest/DEX and v2-signature checks only; no Android or IPC execution",
            "package": PKG,
            "service": f"{PKG}.EchoService", "process": ":worker", "exported": False,
            "mix_descriptor": MIX, "on_bind_descriptor": BIND,
            "javac": run(a.javac, "-version"),
            "d8": run(a.java, "-cp", a.d8, "com.android.tools.r8.D8", "--version"),
            "aapt2": run(a.aapt2, "version"),
            "tool_sha256": {"d8": UI["D8_SHA"], "aapt2": ARSC["AAPT2_SHA"],
                            "android.jar": ARSC["ANDROID_JAR_SHA"], "apksig": SIG["JAR_SHA256"]},
            "payload_sha256": {name: sha(buf) for name, buf in payloads.items()},
            "apk_sha256": {UNSIGNED: sha(unsigned), SIGNED: sha(signed.read_bytes())},
            "reference_apksig_checked_api": [24, 27], "reference_apksig": verified,
        }
        outputs = {
            UNSIGNED: unsigned,
            SIGNED: signed.read_bytes(),
            "AndroidManifest.bin": payloads[MANIFEST],
            "dump-xmltree.txt": oracle.encode("utf-8"),
            "classes-dex.txt": disasm.encode("utf-8"),
            "provenance.json": (json.dumps(report, indent=2) + "\n").encode("utf-8"),
        }
        for name, data in outputs.items():
            path = a.out / name
            require(not path.exists() or path.read_bytes() == data, f"will not replace {path.name}")
        for name, data in outputs.items():
            (a.out / name).write_bytes(data)
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
