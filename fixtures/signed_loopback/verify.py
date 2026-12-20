"""Independent Androguard AXML/DEX checks. Never execute the Java network probe."""

import hashlib
import json
from pathlib import Path
import struct
import zipfile

from androguard.core.bytecodes.apk import APK
from androguard.core.bytecodes.dvm import DalvikVMFormat


ROOT = Path(__file__).resolve().parent
PKG = "com.example.netfixture"
CLS = "Lcom/example/netfixture/NetworkProbe;"
NS = "{http://schemas.android.com/apk/res/android}"
PERMISSION = "android.permission.INTERNET"


def check(ok, why):
    if not ok:
        raise ValueError(why)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def manifest_shape(node):
    return node.tag, sorted(node.attrib.items()), [manifest_shape(child) for child in node]


def inspect(path, permitted, record):
    check(sha(path.read_bytes()) == record["apk_sha256"], "APK hash mismatch")
    with zipfile.ZipFile(path) as apk:
        check(apk.namelist() == ["AndroidManifest.xml", "classes.dex"] and apk.testzip() is None,
              "unexpected APK contents")
        members = {n: apk.read(n) for n in apk.namelist()}
    check({n: sha(b) for n, b in members.items()} == record["payload_sha256"], "payload hash mismatch")
    check(PERMISSION.encode("ascii") in members["AndroidManifest.xml"], "missing shared string-pool control")
    external = APK(str(path))
    xml = external.get_android_manifest_xml()
    sdk = xml.find("uses-sdk")
    check(xml.get("package") == external.get_package() == PKG and
          int(xml.get(NS + "versionCode"), 0) == 42 and not external.get_main_activities() and
          sdk.get(NS + "minSdkVersion") == "24" and sdk.get(NS + "targetSdkVersion") == "28",
          "unexpected package, launcher or SDK")
    declarations = xml.findall("./uses-permission")
    names = [node.get(NS + "name") for node in declarations]
    check(names == external.get_permissions() == ([PERMISSION] if permitted else []), "direct permission declaration mismatch")
    for decl in declarations:
        xml.remove(decl)
    return manifest_shape(xml), members["classes.dex"]


def throws_annotation(dex, cls, method):
    def uint(off):
        return struct.unpack_from("<I", dex, off)[0]

    def uleb(off):
        value = 0
        for shift in range(0, 35, 7):
            byte = dex[off]
            off += 1
            value |= (byte & 127) << shift
            if byte < 128:
                return value, off
        raise ValueError("unbounded annotation item")

    def text(sid):
        offset = uint(uint(60) + 4 * sid)
        count, offset = uleb(offset)
        check(dex[offset + count] == 0, "unexpected annotation ASCII descriptor/name")
        return dex[offset:offset + count].decode("ascii")

    def desc(tid):
        return text(uint(uint(68) + 4 * tid))

    directory = cls.get_annotations_off()
    check(struct.unpack_from("<4I", dex, directory) == (0, 0, 1, 0), "unexpected method annotation directory")
    method_id, anno_set = struct.unpack_from("<2I", dex, directory + 16)
    check(method_id == method.get_method_idx() and uint(anno_set) == 1, "annotation belongs to different method")
    item = uint(anno_set + 4)
    typ, pos = uleb(item + 1)
    count, pos = uleb(pos)
    name, pos = uleb(pos)
    check(dex[item] == 2 and desc(typ) == "Ldalvik/annotation/Throws;" and count == 1
          and text(name) == "value" and dex[pos] == 0x1c, "unexpected declared exception annotation")
    count, pos = uleb(pos + 1)
    width = (dex[pos] >> 5) + 1
    check(count == 1 and dex[pos] & 0x1f == 0x18 and width <= 4 and
          desc(int.from_bytes(dex[pos + 1:pos + 1 + width], "little")) == "Ljava/io/IOException;",
          "expected exact IOException annotation target")


def verify_dex(dex):
    [cls] = DalvikVMFormat(dex).get_classes()
    check(cls.get_name() == CLS and cls.get_superclassname() == "Ljava/lang/Object;" and
          cls.get_access_flags() == 0x11 and not cls.get_fields(), "unexpected D8 class")
    methods = {m.get_name(): m for m in cls.get_methods()}
    check(set(methods) == {"<init>", "exchange"}, "unexpected method/class initializer")
    method = methods["exchange"]
    code = method.get_code()
    check(method.get_descriptor() == "()I" and method.get_access_flags() == 9 and
          (code.get_registers_size(), code.get_ins_size(), code.get_outs_size(), code.get_insns_size(),
           code.get_tries_size()) == (3, 0, 3, 30, 0), "D8 frame or exception table changed")
    throws_annotation(dex, cls, method)
    check([(i.get_name(), i.get_output()) for i in method.get_instructions()] == [
        ("new-instance", "v0, Ljava/net/Socket;"),
        ("const-string", "v1, '127.0.0.1'"),
        ("const/16", "v2, 4242"),
        ("invoke-direct", "v0, v1, v2, Ljava/net/Socket;-><init>(Ljava/lang/String; I)V"),
        ("invoke-virtual", "v0, Ljava/net/Socket;->getOutputStream()Ljava/io/OutputStream;"),
        ("move-result-object", "v1"),
        ("const/16", "v2, 37"),
        ("invoke-virtual", "v1, v2, Ljava/io/OutputStream;->write(I)V"),
        ("invoke-virtual", "v0, Ljava/net/Socket;->getInputStream()Ljava/io/InputStream;"),
        ("move-result-object", "v1"),
        ("invoke-virtual", "v1, Ljava/io/InputStream;->read()I"),
        ("move-result", "v1"),
        ("invoke-virtual", "v0, Ljava/net/Socket;->close()V"),
        ("return", "v1"),
    ], "unexpected exact D8 literal/stream/close instruction sequence")


if __name__ == "__main__":
    records = json.loads((ROOT / "provenance.json").read_text(encoding="utf-8-sig"))["archives"]
    yes, no = [inspect(ROOT / name, flag, records[name]) for name, flag in
               (("loopback-permitted.apk", True), ("loopback-no-permission.apk", False))]
    check(yes == no and yes[1] == (ROOT / "classes.dex").read_bytes(),
          "found differences beyond the permission declaration")
    verify_dex(yes[1])
    print("PASS: same D8/AXML aside from direct INTERNET declaration; exact loopback/write/read/close code and Throws annotation (no sockets run)")
