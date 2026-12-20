"""Offline AAPT2 reproduction and independent APK label oracle for owned fixtures."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile
from zipfile import ZipFile


ROOT = Path(__file__).resolve().parent
PACKAGE = "com.example.arscfixture"
EXPECTED = {"A": "Café 42 ☀", "B": "Chào 99 ☂"}
AAPT2_SHA = "6bd8298aeca3597acdfa1cb971c013a53f6015746e25041d5e8b1c58f0cb21ff"
ANDROID_JAR_SHA = "6cea1df3efb77103ac3e2beb9bf4718964b0e0869ab16d39d29d5cbae1c147ad"
AAPT2_JAR_SHA = "accc1e00e028708576dd207ffce67425d55779db3b824918d70302b2a2a3664b"
PLATFORM_ZIP_SHA1 = "1f2e9478d6a7601425ceaa553311dc43191f103d"
ANDROID_LABEL_ATTR = 0x01010001


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def cmd(aapt2, *args):
    reply = subprocess.run([str(aapt2), *map(str, args)], check=True, capture_output=True,
                           timeout=10, creationflags=subprocess.CREATE_NO_WINDOW)
    return reply.stdout.decode("utf-8")


def chunks(buf, start):
    while start < len(buf):
        ty, hdr, size = struct.unpack_from("<HHI", buf, start)
        require(8 <= hdr <= size and size <= len(buf) - start and size % 4 == 0, "wrong chunk size")
        yield ty, hdr, buf[start:start + size]
        start += size


def compiled_label_id(axml):
    """Find the framework label attribute and its typed value in binary XML."""
    require(struct.unpack_from("<HHI", axml) == (3, 8, len(axml)), "not one compiled XML")
    ids, label = (), []
    for kind, hdr, data in chunks(axml, 8):
        if kind == 0x0180:
            require(hdr == 8 and not ids, "unexpected AXML resource map")
            ids = struct.unpack_from(f"<{(len(data) - hdr)//4}I", data, hdr)
        elif kind == 0x0102:
            attrs_start, size, count = struct.unpack_from("<HHH", data, hdr + 8)
            require(size == 20 and hdr + attrs_start + 20 * count == len(data),
                    "unexpected AXML attribute layout")
            for i in range(count):
                pos = hdr + attrs_start + 20*i
                ns, name, raw, value_size, pad, vtype, value = struct.unpack_from("<IIIHBBI", data, pos)
                if name < len(ids) and ids[name] == ANDROID_LABEL_ATTR:
                    require(value_size == 8 and pad == 0 and vtype == 0x01,
                            "android:label is not TYPE_REFERENCE")
                    require(ns != 0xffffffff and value >> 24 == 0x7f, "not an app resource reference")
                    label.append(value)
    require(len(label) == 1, "not exactly one compiled android:label")
    return label[0]


def observe_table(arsc):
    """Observe the real package's encoding knobs, not decode values for the oracle."""
    kind, hdr, size, count = struct.unpack_from("<HHII", arsc)
    require(kind == 2 and hdr == 12 and size == len(arsc) and count == 1, "not one resource package")
    notes = {"top_level_chunks": [], "types": []}
    for ty, head, data in chunks(arsc, hdr):
        notes["top_level_chunks"].append(f"0x{ty:04x}")
        if ty != 0x0200:
            continue
        notes["package_header_bytes"] = head
        notes["package_id"] = struct.unpack_from("<I", data, 8)[0]
        for inner, h, payload in chunks(data, head):
            if inner == 0x0201:
                type_id, flags, _, count, start, config = struct.unpack_from("<BBHIII", payload, 8)
                notes["types"].append({"id": type_id, "flags": flags, "entry_count": count,
                                       "entries_start": start, "header_bytes": h,
                                       "config_bytes": config,
                                       "config_payload_all_zero": not any(payload[24:20+config])})
    return notes


def builds(aapt2, android_jar, scratch):
    stable_ids = scratch / "stable-ids.txt"
    for variant in ("A", "B"):
        compiled = scratch / variant
        compiled.mkdir()
        cmd(aapt2, "compile", "--source-path", "res/values/strings.xml", "-o", compiled,
            ROOT / f"src/{variant}/values/strings.xml")
        intermediates = list(compiled.glob("*.flat"))
        require(len(intermediates) == 1, "expected one AAPT2 flat values file")
        apk = scratch / f"label-{variant}.apk"
        extra = ["--emit-ids", stable_ids] if variant == "A" else ["--stable-ids", stable_ids]
        cmd(aapt2, "link", "-o", apk, "-I", android_jar, "--manifest",
            ROOT / "src/AndroidManifest.xml", "-0", "arsc", *extra, intermediates[0])
    return tuple(scratch / f"label-{v}.apk" for v in ("A", "B"))


def oracle(aapt2, apk, variant):
    with ZipFile(apk) as z:
        require(set(z.namelist()) == {"AndroidManifest.xml", "resources.arsc"}
                and len(z.namelist()) == 2, "unexpected archive contents")
        manifest, table = (z.read(n) for n in ("AndroidManifest.xml", "resources.arsc"))
        resource_id = compiled_label_id(manifest)
        require(z.getinfo("resources.arsc").compress_type == 0, "table should be stored")
        require(z.testzip() is None, "APK ZIP CRC check failed")
    resources = cmd(aapt2, "dump", "resources", apk)
    xml = cmd(aapt2, "dump", "xmltree", "--file", "AndroidManifest.xml", apk)
    resource_rows = resources.splitlines()
    label_id = f"0x{resource_id:08x}"
    matches = [i for i, row in enumerate(resource_rows) if f"resource {label_id}" in row and "string/title" in row]
    require(len(matches) == 1, f"AAPT2 did not report resource ID {label_id}")
    require(EXPECTED[variant] in resource_rows[matches[0]+1], "AAPT2 string oracle differs")
    require("android:label" in xml and re.search(rf"(?i)android:label.*(?:{label_id}|@{label_id[2:]})", xml),
            "AAPT2 xmltree did not report the same label ID")
    note = {"apk_sha256": sha(apk.read_bytes()), "manifest_sha256": sha(manifest),
            "resources_sha256": sha(table), "resource_id": label_id,
            "value": EXPECTED[variant], "utf8_hex": EXPECTED[variant].encode("utf-8").hex(),
            "table": observe_table(table)}
    return note, resources, xml


def build(aapt2, android_jar, out):
    require(aapt2.is_file() and sha(aapt2.read_bytes()) == AAPT2_SHA, "unexpected pinned AAPT2 exe")
    require(android_jar.is_file() and sha(android_jar.read_bytes()) == ANDROID_JAR_SHA, "unexpected android.jar")
    notes = {"aapt2_version": cmd(aapt2, "version").strip(), "aapt2_exe_sha256": AAPT2_SHA,
             "aapt2_google_jar_sha256": AAPT2_JAR_SHA, "platform_zip_google_sha1": PLATFORM_ZIP_SHA1,
             "android_jar_sha256": ANDROID_JAR_SHA, "package": PACKAGE, "archives": {}}
    with tempfile.TemporaryDirectory(prefix="owned-arsc-check-") as d:
        temp = Path(d)
        for name in ("run1", "run2"):
            (temp/name).mkdir()
        first = builds(aapt2, android_jar, temp/"run1")
        second = builds(aapt2, android_jar, temp/"run2")
        for variant, one, two in zip(("A", "B"), first, second):
            require(one.read_bytes() == two.read_bytes(), "AAPT2 build was not byte-reproducible")
            note, resources, xml = oracle(aapt2, one, variant)
            notes["archives"][one.name] = note
            (out/one.name).write_bytes(one.read_bytes())
            with ZipFile(one) as archive:
                raw_table = archive.read("resources.arsc")
            require(sha(raw_table) == note["resources_sha256"], "extracted resource table changed")
            (out/f"resources-{variant}.arsc").write_bytes(raw_table)
            (out/f"dump-{variant}-resources.txt").write_text(resources, encoding="utf-8", newline="\n")
            (out/f"dump-{variant}-xmltree.txt").write_text(xml, encoding="utf-8", newline="\n")
    a, b = notes["archives"]["label-A.apk"], notes["archives"]["label-B.apk"]
    require(a["manifest_sha256"] == b["manifest_sha256"] and a["resource_id"] == b["resource_id"]
            and a["resources_sha256"] != b["resources_sha256"], "A/B changed wrong payload or shared string")
    (out/"provenance.json").write_text(json.dumps(notes, ensure_ascii=False, indent=2)+"\n",
                                        encoding="utf-8", newline="\n")
    for name, note in notes["archives"].items():
        # Stdout may be captured under a legacy Windows code page.
        print(f"{name}: {note['resource_id']} utf8={note['utf8_hex']} table={note['table']}")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--aapt2", type=Path, required=True)
    p.add_argument("--android-jar", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    args = p.parse_args()
    output = args.out.resolve(strict=True)
    require(output.is_dir(), "output must be an explicit existing directory")
    build(args.aapt2.resolve(strict=True), args.android_jar.resolve(strict=True), output)
