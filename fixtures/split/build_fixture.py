"""Rebuild the first-party manifest-only APK set. No SDK or third-party bytes."""
from io import BytesIO
from pathlib import Path
from struct import pack
from zipfile import ZIP_STORED, ZipFile, ZipInfo

HERE = Path(__file__).resolve().parent
PACKAGE = "com.example.splits"
URI = "http://schemas.android.com/apk/res/android"
NONE = 0xffffffff
CASES = (
    ("base.apk", None, 42),
    ("config.arm64_v8a.apk", "config.arm64_v8a", 42),
    ("config.en.apk", "config.en", 42),
    ("config.en.v43.apk", "config.en", 43),
)


def fields(fmt, *values):
    return pack("<" + fmt, *values)


def chunk(kind, header_size, payload):
    return fields("HHI", kind, header_size, 8 + len(payload)) + payload


def manifest(split, version):
    names = ["versionCode", "android", URI, "manifest", "package", PACKAGE]
    if split is not None:
        names += ["split", split]
    index = names.index
    offsets, data = [], bytearray()
    for name in names:
        raw = name.encode("ascii")
        assert len(raw) < 128
        offsets.append(len(data))
        data.extend(bytes((len(raw), len(raw))) + raw + b"\0")
    data.extend(bytes(-len(data) % 4))
    pool = chunk(0x0001, 28, fields("5I", len(names), 0, 0x100, 28 + 4*len(names), 0)
                 + fields(f"{len(names)}I", *offsets) + data)
    # index 0 is android.R.attr.versionCode. package/split are not in Android's namespace.
    resources = chunk(0x0180, 8, fields("I", 0x0101021b))

    def node(kind, payload):
        return chunk(kind, 16, fields("II", 1, NONE) + payload)

    def string_attr(key, value):
        return fields("IIIHBBI", NONE, index(key), index(value), 8, 0, 0x03, index(value))

    attrs = [string_attr("package", PACKAGE),
             fields("IIIHBBI", index(URI), index("versionCode"), NONE, 8, 0, 0x10, version)]
    if split is not None:
        attrs.append(string_attr("split", split))

    ns = fields("II", index("android"), index(URI))
    tag = fields("II", NONE, index("manifest"))
    start = node(0x0102, tag + fields("6H", 20, 20, len(attrs), 0, 0, 0) + b"".join(attrs))
    return chunk(0x0003, 8, pool + resources + node(0x0100, ns) + start
                 + node(0x0103, tag) + node(0x0101, ns))


def apk(split, version):
    stream = BytesIO()
    entry = ZipInfo("AndroidManifest.xml", (1980, 1, 1, 0, 0, 0))
    entry.create_system = 3
    entry.external_attr = 0o100644 << 16
    entry.compress_type = ZIP_STORED
    with ZipFile(stream, "w", allowZip64=False) as archive:
        archive.writestr(entry, manifest(split, version))
    return stream.getvalue()


if __name__ == "__main__":
    for path, split, version in CASES:
        (HERE / path).write_bytes(apk(split, version))

