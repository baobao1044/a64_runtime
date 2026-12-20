"""Build/verify our unsigned, deterministic, DEFLATE-compressed copy of textview.apk.

Python 3.12 / zlib 1.3.1 are used for the checked-in byte-for-byte reference.
This does not build or sign Android code; the existing guest bytes are preserved.
Without --write this command is read-only. Requires only Python's standard library.
"""
import argparse
import hashlib
import io
import json
import platform
from pathlib import Path
import struct
import zipfile
import zlib

HERE = Path(__file__).resolve().parent
STORED = HERE.parent / "textview" / "textview.apk"
APK = HERE / "textview-deflate.apk"
VECTORS = HERE / "raw-vectors.json"
REPORT = HERE / "verification.json"
INPUT_SHA = "b2ca9eb1d940affa3c8986c191e3ab058f766650c80584c1a5266d3481548636"
NAMES = ["AndroidManifest.xml", "classes.dex"]
sha = lambda b: hashlib.sha256(b).hexdigest()


def check(ok, message):
    if not ok:
        raise ValueError(message)


def pretty(data):
    return (json.dumps(data, indent=2, ensure_ascii=True) + "\n").encode("ascii")


def build_apk(source):
    encoded = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(source)) as src, zipfile.ZipFile(encoded, "w", allowZip64=False) as dst:
        check(src.namelist() == NAMES, "unexpected inputs or duplicate names")
        for old in src.infolist():
            check(old.compress_type == zipfile.ZIP_STORED, f"{old.filename}: input not stored")
            info = zipfile.ZipInfo(old.filename, old.date_time)
            info.create_system, info.external_attr, info.internal_attr = old.create_system, old.external_attr, old.internal_attr
            dst.writestr(info, src.read(old), compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
    return encoded.getvalue()


def inspect(source, candidate):
    report = []
    with zipfile.ZipFile(io.BytesIO(source)) as src, zipfile.ZipFile(io.BytesIO(candidate)) as dst:
        check(src.testzip() is None and dst.testzip() is None, "ZIP CRC test failed")
        check(src.namelist() == dst.namelist() == NAMES, "member order changed")
        for a, b in zip(src.infolist(), dst.infolist()):
            expected, decoded = src.read(a), dst.read(b)
            check(expected == decoded and a.date_time == b.date_time and a.CRC == b.CRC, f"{b.filename}: contents or metadata changed")
            check(b.compress_type == 8 and a.file_size == b.file_size, "bad method or length")
            off = b.header_offset
            sig, ver, flags, method, time, date, crc, packed, size, fn, extra = struct.unpack_from("<IHHHHHIIIHH", candidate, off)
            check(sig == 0x04034b50 and method == 8 and flags == 0, "bad local header")
            check((crc, packed, size) == (b.CRC, b.compress_size, b.file_size), "central/local metadata differs")
            start = off + 30 + fn + extra
            stream = candidate[start:start+packed]
            raw = zlib.decompressobj(wbits=-15)
            independent = raw.decompress(stream) + raw.flush()
            check(independent == expected and raw.eof and not raw.unused_data and not raw.unconsumed_tail, "raw DEFLATE mismatch")
            check(zlib.crc32(independent) == b.CRC, "independent CRC mismatch")
            report.append({"name": b.filename, "timestamp": list(b.date_time), "method": b.compress_type,
                           "raw_block_type_first": (stream[0] >> 1) & 3, "bytes": size, "packed": packed,
                           "crc32": f"{crc:08x}", "sha256_uncompressed": sha(expected)})
    return report


def vectors():
    definitions = [
        ("stored", 0, zlib.Z_DEFAULT_STRATEGY, "rust-android-emulator", 1, 0),
        ("fixed", 9, zlib.Z_FIXED, "abc123", 8, 1),
        ("dynamic", 9, zlib.Z_DEFAULT_STRATEGY, "the quick brown fox jumps over the lazy dog. ", 64, 2),
    ]
    result = []
    for name, level, strategy, unit, repeat, intended in definitions:
        body = unit.encode("ascii") * repeat
        enc = zlib.compressobj(level, zlib.DEFLATED, -15, 8, strategy)
        raw = enc.compress(body) + enc.flush()
        first = (raw[0] >> 1) & 3
        check(first == intended and zlib.decompress(raw, -15) == body, "bad vector: " + name)
        result.append({"name": name, "btype": first, "raw_hex": raw.hex(), "expected_ascii_unit": unit,
                       "repeat": repeat, "size": len(body), "crc32": f"{zlib.crc32(body):08x}"})
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="regenerate the compressed APK and verification files")
    args = parser.parse_args()
    source = STORED.read_bytes()
    check(sha(source) == INPUT_SHA, "source fixture changed; review its digest before regeneration")
    rebuilt = build_apk(source)
    vec = pretty(vectors())
    if args.write:
        APK.write_bytes(rebuilt)
        VECTORS.write_bytes(vec)
    blob = APK.read_bytes()
    findings = inspect(source, blob)
    check(blob == rebuilt == build_apk(source), "APK is not byte reproducible on this zlib version")
    check(VECTORS.read_bytes() == vec, "vectors are not byte reproducible on this zlib version")
    report = {"source_sha256": sha(source), "apk_sha256": sha(blob), "apk_bytes": len(blob), "entries": findings,
              "vectors_btype": [0, 1, 2], "raw_zlib_and_zipfile_match": True, "deterministic_rebuild_match": True}
    if args.write:
        REPORT.write_bytes(pretty({**report, "reference_python": platform.python_version(), "reference_zlib": zlib.ZLIB_RUNTIME_VERSION}))
    saved = json.loads(REPORT.read_bytes())
    check(all(saved.get(key) == val for key, val in report.items()), "saved reference report differs")
    print(pretty(report).decode("ascii"), end="")


if __name__ == "__main__":
    main()

