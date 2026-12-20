"""Offline reproduction and independent verification of two owned UI APKs."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import struct
import subprocess
import tempfile
import zipfile
import zlib


ROOT = Path(__file__).resolve().parent
SOURCES = ROOT / "src"
ARSC_ROOT = ROOT.parent / "arsc_label"
SIG_ROOT = ROOT.parent / "signed_splits"
ARSC = runpy.run_path(str(ARSC_ROOT / "build_fixture.py"))
SIG = runpy.run_path(str(SIG_ROOT / "build_fixture.py"))
PACKAGE = "com.example.resourceui"
ACTIVITY = "Lcom/example/resourceui/MainActivity;"
RESOURCE_ID = 0x7f010001
MANIFEST_LABEL_ID = 0x7f010000
D8_SHA = "59753e70a74f918389cc87f1b7d66b5c0862932559167425708ded159e3de439"
MEMBERS = ("AndroidManifest.xml", "classes.dex", "resources.arsc")
EXPECTED = {"A": "Caf\u00e9 42 \u2600", "B": "Ch\u00e0o 99 \u2602"}


def run(*args, cwd=None):
    process = subprocess.run(
        list(map(str, args)), cwd=cwd, text=True, encoding="utf-8",
        errors="replace", stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        check=False, timeout=60, creationflags=subprocess.CREATE_NO_WINDOW)
    if process.returncode:
        raise RuntimeError(f"{args[0]} exited {process.returncode}:\n"
                           f"{process.stdout}\n{process.stderr}")
    return process.stdout.strip() or process.stderr.strip()


def require(condition, why):
    if not condition:
        raise ValueError(why)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def pin(path, expected):
    require(sha256(path.read_bytes()) == expected, f"tool digest differs: {path.name}")


def unpack(fmt, buf, p):
    return struct.unpack_from("<" + fmt, buf, p)


def instructions(dex):
    """Decode the sole expected pair of methods directly from genuine DEX bytes."""
    require(dex[:8] == b"dex\n035\0" and len(dex) == unpack("I", dex, 32)[0]
            and dex[12:32] == hashlib.sha1(dex[32:]).digest()
            and unpack("I", dex, 8)[0] == zlib.adler32(dex[12:]),
            "unexpected DEX header, signature or checksum")
    strings, types, protos, _, methods, classes = [
        unpack("II", dex, off) for off in range(56, 104, 8)]
    require(classes[0] == 1, "expected one DEX class")

    def uleb(p):
        value = 0
        for i in range(5):
            byte = dex[p + i]
            value |= (byte & 127) << (7 * i)
            if byte < 128:
                return value, p + i + 1
        raise ValueError("invalid fixture ULEB128")

    def at(section, i, stride):
        require(i < section[0], "DEX index out of bounds")
        return section[1] + stride * i

    def string(i):
        n, start = uleb(unpack("I", dex, at(strings, i, 4))[0])
        require(dex[start + n] == 0, "expected ASCII-only DEX string")
        return dex[start:start + n].decode("ascii")

    def typ(i):
        return string(unpack("I", dex, at(types, i, 4))[0])

    def method(i):
        owner, proto, name = unpack("HHI", dex, at(methods, i, 8))
        _, ret, args = unpack("III", dex, at(protos, proto, 12))
        args = unpack(f"{unpack('I', dex, args)[0]}H", dex, args + 4) if args else []
        return f"{typ(owner)}->{string(name)}({''.join(map(typ, args))}){typ(ret)}"

    _, access, super_type, _, _, _, p, _ = unpack("8I", dex, classes[1])
    require(access == 0x1 and typ(super_type) == "Landroid/app/Activity;",
            "expected public Activity subclass")
    data_sizes = []
    for _ in range(4):
        v, p = uleb(p)
        data_sizes.append(v)
    require(data_sizes == [0, 0, 1, 1], "expected constructor and onCreate only")
    report, lines = [], []
    for expected in (ACTIVITY + "-><init>()V", ACTIVITY + "->onCreate(Landroid/os/Bundle;)V"):
        mid, p = uleb(p)
        flags, p = uleb(p)
        code, p = uleb(p)
        label = method(mid)
        require(label == expected, "different class method encountered")
        regs, inputs, outs, tries, _, size = unpack("4H2I", dex, code)
        require(tries == 0 and flags == (0x10001 if "<init>" in label else 0x1),
                "unexpected method flags or handlers")
        lines.append(f"{label}  (regs={regs}, ins={inputs}, outs={outs}, units={size})")
        codewords = unpack(f"{size}H", dex, code + 16)
        ops, pc = [], 0
        while pc < size:
            word = codewords[pc]
            opcode, reg = word & 0xff, word >> 8
            if opcode in {0x6e, 0x6f, 0x70}:
                invoke = {0x6e: "invoke-virtual", 0x6f: "invoke-super", 0x70: "invoke-direct"}[opcode]
                index, regset = codewords[pc+1:pc+3]
                args = [(regset >> (4*i)) & 15 for i in range(4)] + [reg & 15]
                registers = ", ".join(f"v{x}" for x in args[:reg >> 4])
                width, op = 3, f"{invoke} {{{registers}}}, {method(index)}"
            elif opcode == 0x22:
                width, op = 2, f"new-instance v{reg}, {typ(codewords[pc+1])}"
            elif opcode == 0x14:
                lo, hi = codewords[pc+1:pc+3]
                width, op = 3, f"const v{reg}, 0x{lo | hi << 16:08x}"
            elif word == 0x000e:
                width, op = 1, "return-void"
            else:
                raise ValueError(f"unexpected fixture DEX opcode at {pc}: {opcode:#x}")
            raw = " ".join(f"{w:04x}" for w in codewords[pc:pc+width])
            lines.append(f"  {pc:04x}: {raw:14s} {op}")
            ops.append(op)
            pc += width
        report.append((regs, inputs, outs, size, ops))
    require(report == [
        (1, 1, 1, 4, [
            "invoke-direct {v0}, Landroid/app/Activity;-><init>()V",
            "return-void",
        ]),
        (3, 2, 2, 18, [
            "invoke-super {v1, v2}, Landroid/app/Activity;->onCreate(Landroid/os/Bundle;)V",
            "new-instance v2, Landroid/widget/TextView;",
            "invoke-direct {v2, v1}, Landroid/widget/TextView;-><init>(Landroid/content/Context;)V",
            f"const v0, 0x{RESOURCE_ID:08x}",
            "invoke-virtual {v2, v0}, Landroid/widget/TextView;->setText(I)V",
            f"invoke-virtual {{v1, v2}}, {ACTIVITY}->setContentView(Landroid/view/View;)V",
            "return-void",
        ]),
    ], f"exact D8 onCreate shape differs: {report!r}")
    return "\n".join(lines) + "\n"


def pack(path, payloads):
    with zipfile.ZipFile(path, "w", allowZip64=False) as apk:
        for name, payload in zip(MEMBERS, payloads):
            zi = zipfile.ZipInfo(name)
            zi.create_system = 0
            zi.external_attr = 0x20  # Ordinary DOS archive bit, not a Unix mode.
            require(apk.fp is not None, "closed ZIP output")
            n = -(apk.fp.tell() + 30 + len(name)) % 4
            if n:
                # A normal extra-field TLV; the four-byte header preserves alignment.
                zi.extra = struct.pack("<HH", 0xa11e, n) + bytes(n)
            apk.writestr(zi, payload, zipfile.ZIP_STORED)


def payloads(path):
    data = path.read_bytes()
    with zipfile.ZipFile(path) as apk:
        require(set(apk.namelist()) == set(MEMBERS) and len(apk.namelist()) == len(MEMBERS)
                and apk.testzip() is None, "unexpected APK ZIP members or CRC")
        i = apk.getinfo("resources.arsc")
        local_name, local_extra = unpack("HH", data, i.header_offset + 26)
        offset = i.header_offset + 30 + local_name + local_extra
        require(i.compress_type == zipfile.ZIP_STORED and not i.flag_bits & 8 and offset % 4 == 0,
                "APK table is not stored and 4-byte aligned")
        return tuple(apk.read(n) for n in MEMBERS)


def build_variant(tools, temp, variant):
    a = tools
    temp.mkdir()
    gen, classes, dex = [temp / name for name in ("java", "classes", "dex")]
    for path in (gen, classes, dex):
        path.mkdir()
    values = ARSC_ROOT / f"src/{variant}/values/strings.xml"
    run(a.aapt2, "compile", "--source-path", "res/values/strings.xml", "-o", temp, values)
    [compiled] = temp.glob("*.flat")
    linked = temp / "aapt2-linked.apk"
    run(a.aapt2, "link", "-o", linked, "-I", a.android_jar, "--manifest",
        "src/AndroidManifest.xml", "--stable-ids", SOURCES / "stable-ids.txt",
        "--java", gen, "-0", "arsc", compiled, cwd=ROOT)
    pkg_dir = Path(*PACKAGE.split("."))
    run(a.javac, "--release", "8", "-g:none", "-encoding", "UTF-8", "-cp", a.android_jar,
        "-d", classes, SOURCES / "MainActivity.java", gen / pkg_dir / "R.java")
    # Keep DEX035: the fixture's manifest minSdk stays 24 and the code uses no
    # newer opcode or platform feature. D8 receives only the Activity class.
    run(a.java, "-cp", a.d8, "com.android.tools.r8.D8", "--release", "--min-api", "21",
        "--lib", a.android_jar, "--output", dex, classes / pkg_dir / "MainActivity.class")
    out = temp / f"resource-ui-{variant}.apk"
    with zipfile.ZipFile(linked) as z:
        pack(out, (z.read(MEMBERS[0]), (dex / "classes.dex").read_bytes(), z.read(MEMBERS[2])))
    return out


def verify(a, path, variant):
    xml, dex, arsc = payloads(path)
    desc = instructions(dex)
    require(ARSC["compiled_label_id"](xml) == MANIFEST_LABEL_ID, "compiled Android label ID differs")
    xmltree = run(a.aapt2, "dump", "xmltree", "--file", MEMBERS[0], path)
    for line in (f'A: package="{PACKAGE}"',
                 "android:versionCode(0x0101021b)=42",
                 "android:minSdkVersion(0x0101020c)=24",
                 "android:targetSdkVersion(0x01010270)=28",
                 f"android:label(0x01010001)=@0x{MANIFEST_LABEL_ID:08x}",
                 'android:name(0x01010003)=".MainActivity"',
                 "android:exported(0x01010010)=true",
                 "android.intent.action.MAIN", "android.intent.category.LAUNCHER"):
        require(line in xmltree, f"AAPT2 XML oracle lacks {line!r}\n{xmltree}")
    require("E: uses-permission" not in xmltree, "unexpected manifest permission")
    resources = run(a.aapt2, "dump", "resources", path)
    for rid, resource, value in [
        (MANIFEST_LABEL_ID, "a_decoy", "Ignore this independent entry"),
        (RESOURCE_ID, "title", EXPECTED[variant]),
    ]:
        pattern = (rf'(?m)resource 0x{rid:08x} string/{resource}[ \t]*\r?\n[ \t]+\(\) "'
                   + re.escape(value) + r'"[ \t]*$')
        require(re.search(pattern, resources) is not None,
                f"AAPT2 string oracle differs for {variant}/{resource}:\n{resources}")
    report = {
        "apk_sha256": sha256(path.read_bytes()), "bytes": path.stat().st_size,
        "payload_sha256": dict(zip(MEMBERS, map(sha256, (xml, dex, arsc)))),
        "guest_resource_id": f"0x{RESOURCE_ID:08x}",
        "manifest_label_id": f"0x{MANIFEST_LABEL_ID:08x}",
        "expected_text": EXPECTED[variant],
        "expected_utf8_hex": EXPECTED[variant].encode("utf-8").hex(),
        "table": ARSC["observe_table"](arsc),
    }
    return report, desc, resources + "\n", xmltree + "\n"


def sign_pair(a, work, unsigned):
    if a.apksig is None:
        return None
    pin(a.apksig, SIG["JAR_SHA256"])
    run(a.javac, "--release", "8", "-g:none", "-cp", a.apksig, "-d", work,
        SIG_ROOT / "ApksigFixture.java")
    oracle = [a.java, "-cp", f"{work}{os.pathsep}{a.apksig}", "ApksigFixture"]
    key = work / "resource-ui-test-only.p12"
    run(a.keytool, "-genkeypair", "-keyalg", "RSA", "-keysize", "2048", "-sigalg", "SHA256withRSA",
        "-storetype", "PKCS12", "-storepass", "fixture-only", "-keypass", "fixture-only",
        "-dname", "CN=Owned Resource UI Fixture", "-validity", "365", "-alias", "fixture",
        "-keystore", key, "-noprompt")
    records = {}
    for path in unsigned:
        signed = work / f"{path.stem}-v2.apk"
        run(*oracle, "sign", key, path, signed)
        ref = run(*oracle, "verify", signed)
        match = re.fullmatch("v2-only rsa2048 cert_sha256=([0-9a-f]{64}) warnings=0", ref)
        require(match and payloads(path) == payloads(signed), "signing oracle or payload differs")
        records[signed] = {
            "apk_sha256": sha256(signed.read_bytes()), "bytes": signed.stat().st_size,
            "unsigned_payload_basis": path.name, "reference_apksig": ref,
            "signer_cert_sha256": match[1],
        }
    require(len({r["signer_cert_sha256"] for r in records.values()}) == 1, "test signer differs")
    return records


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for arg in ("jdk", "d8", "aapt2", "android-jar", "out", "apksig", "compare"):
        ap.add_argument("--" + arg, type=lambda p: Path(p).resolve(),
                        required=arg not in {"apksig", "compare"})
    a = ap.parse_args()
    require(a.out.is_dir(), "--out must already exist")
    for name in ("javac", "java", "keytool"):
        setattr(a, name, a.jdk / f"bin/{name}.exe")
    pin(a.d8, D8_SHA)
    pin(a.aapt2, ARSC["AAPT2_SHA"])
    pin(a.android_jar, ARSC["ANDROID_JAR_SHA"])
    report = {
        "scope": "owned offline build; no Android installation, UI launch or runtime claim",
        "javac": run(a.javac, "-version"),
        "d8": run(a.java, "-cp", a.d8, "com.android.tools.r8.D8", "--version"),
        "d8_sha256": D8_SHA,
        "aapt2": run(a.aapt2, "version"),
        "aapt2_sha256": ARSC["AAPT2_SHA"],
        "android_jar_sha256": ARSC["ANDROID_JAR_SHA"],
        "unsigned_archives": {},
    }
    with tempfile.TemporaryDirectory(prefix="resource-ui-", dir=a.out) as scratch:
        work = Path(scratch)
        first = [build_variant(a, work / f"1-{v}", v) for v in EXPECTED]
        second = [build_variant(a, work / f"2-{v}", v) for v in EXPECTED]
        check_a, check_b = map(payloads, first)
        require(check_a[:2] == check_b[:2] and check_a[2] != check_b[2],
                "A/B must differ only in resource table payload")
        outputs = {}
        for one, two, variant in zip(first, second, EXPECTED):
            require(one.read_bytes() == two.read_bytes(), "unsigned rebuild differs")
            note, disasm, strs, xml = verify(a, one, variant)
            report["unsigned_archives"][one.name] = note
            outputs[one.name] = one.read_bytes()
            outputs[f"dump-{variant}-resources.txt"] = strs.encode("utf-8")
            outputs[f"dump-{variant}-xmltree.txt"] = xml.encode("utf-8")
            outputs["classes-dex.txt"] = disasm.encode("utf-8")
            if a.compare:
                require(one.read_bytes() == (a.compare/one.name).read_bytes(),
                        f"checked-in unsigned APK differs: {one.name}")
        if (signatures := sign_pair(a, work, first)) is not None:
            report["apksig_sha256"] = SIG["JAR_SHA256"]
            report["signed_archives"] = {p.name: r for p, r in signatures.items()}
            outputs.update({p.name: p.read_bytes() for p in signatures})
        outputs["provenance.json"] = (json.dumps(report, indent=2, ensure_ascii=True) + "\n").encode()
        for name, data in outputs.items():
            path = a.out / name
            require(not path.exists() or path.read_bytes() == data,
                    f"refusing to replace differing output: {name}")
        for name, data in outputs.items():
            (a.out / name).write_bytes(data)
    print(json.dumps(report, indent=2, ensure_ascii=True))


if __name__ == "__main__":
    main()
