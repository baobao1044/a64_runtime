"""Independently inspect Android manifest, ZIP methods and exact small signed asset payloads."""

import hashlib
import json
from pathlib import Path
import struct
import zipfile
import zlib

from androguard.core.bytecodes.apk import APK


ROOT = Path(__file__).resolve().parent
NS = "{http://schemas.android.com/apk/res/android}"
CASES = (("base.apk", None, "assets/base.txt", b"Hello from verified base", 0),
         ("feature-A.apk", "feature_assets", "assets/hello.txt", b"Hello from verified split A", 8),
         ("feature-B.apk", "feature_assets", "assets/hello.txt", b"Hello from verified split B", 8))


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def local_payload(raw, info):
    fields = struct.unpack_from("<4s5H3I2H", raw, info.header_offset)
    signature, _, flags, method, _, _, crc, packed_bytes, plain_bytes, namelen, extralen = fields
    require(signature == b"PK\x03\x04" and not flags & 8 and
            (method, crc, packed_bytes, plain_bytes) == (info.compress_type, info.CRC, info.compress_size, info.file_size),
            "unexpected local ZIP metadata")
    start_name = info.header_offset + 30
    start_data = start_name + namelen + extralen
    require(raw[start_name:start_name + namelen] == info.filename.encode("ascii") and
            start_data + packed_bytes <= len(raw) and plain_bytes <= 64, "invalid fixture asset bounds")
    packed = raw[start_data:start_data + packed_bytes]
    if method == 8:
        dec = zlib.decompressobj(-zlib.MAX_WBITS)
        plain = dec.decompress(packed, 65)
        require(dec.eof and not dec.unused_data and not dec.unconsumed_tail, "unexpected raw DEFLATE terminator")
    else:
        require(method == 0, "unexpected ZIP method")
        plain = packed
    require(len(plain) == plain_bytes and zlib.crc32(plain) == crc, "asset length/CRC mismatch")
    return plain


def main():
    records = json.loads((ROOT / "provenance.json").read_text(encoding="utf-8-sig"))["archives"]
    require(set(records) == {case[0] for case in CASES}, "unexpected APK names")
    axmls = []
    for name, split, asset, expected, method in CASES:
        path = ROOT / name
        raw = path.read_bytes()
        record = records[name]
        require(sha(raw) == record["apk_sha256"], "APK hash does not match provenance")
        external = APK(str(path))
        axml = external.get_android_manifest_xml()
        require(external.get_package() == axml.get("package") == "com.example.assetsplit" and
                axml.get("split") == split and int(axml.get(NS + "versionCode"), 0) == 42 and
                not external.get_main_activities() and not external.get_permissions(), "manifest mismatch")
        with zipfile.ZipFile(path) as z:
            require(z.namelist() == ["AndroidManifest.xml", asset], "unexpected APK archive payload")
            axmls.append(z.read("AndroidManifest.xml"))
            info = z.getinfo(asset)
            actual = local_payload(raw, info)
            require(info.compress_type == method and actual == expected == z.read(asset) and
                    sha(actual) == record["asset_sha256"], "asset not identical to expected UTF-8 bytes")
        print(f"{name}: ZIP method {method}, {asset} = {actual.decode('utf-8')!r}")
    require(axmls[1] == axmls[2], "feature swap does not preserve the manifest bytes")
    print("PASS: same feature identity; independent local ZIP/DEFLATE and CRC match exact raw asset bytes")


if __name__ == "__main__":
    main()
