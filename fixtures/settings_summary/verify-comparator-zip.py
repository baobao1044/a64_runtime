"""Check ordinary ZIP structure and CRCs on a newly built owned APK."""
import io
import struct
import sys
import zipfile
from pathlib import Path


def require_extra_tlvs(raw: bytes, location: str) -> None:
    cursor = 0
    while cursor < len(raw):
        if len(raw) - cursor < 4:
            raise ValueError(f"{location}: incomplete ZIP extra header")
        _, size = struct.unpack_from("<HH", raw, cursor)
        cursor += 4 + size
        if cursor > len(raw):
            raise ValueError(f"{location}: incomplete ZIP extra payload")


def main(path: Path) -> None:
    if not 0 < path.stat().st_size <= 2 * 1024 * 1024:
        raise ValueError("Owned APK exceeds the portable input CLI size profile")
    data = path.read_bytes()
    with zipfile.ZipFile(io.BytesIO(data), "r") as archive:
        entries = archive.infolist()
        names = [entry.filename for entry in entries]
        if len(names) != len(set(names)) or not {
            "AndroidManifest.xml", "classes.dex", "resources.arsc"
        }.issubset(names):
            raise ValueError("Expected unique manifest, DEX and resource table")
        if sum(entry.file_size for entry in entries) > 8 * 1024 * 1024:
            raise ValueError("Owned fixture exceeds preflight expansion limit")
        for entry in entries:
            name = entry.filename
            offset = entry.header_offset
            require_extra_tlvs(entry.extra, f"{name} central directory")
            if data[offset:offset + 4] != b"PK\x03\x04":
                raise ValueError(f"{name}: missing local header")
            name_len, extra_len = struct.unpack_from("<HH", data, offset + 26)
            start = offset + 30 + name_len
            extra = data[start:start + extra_len]
            if len(extra) != extra_len:
                raise ValueError(f"{name}: incomplete local extra area")
            require_extra_tlvs(extra, f"{name} local header")
        bad = archive.testzip()
        if bad is not None:
            raise ValueError(f"{bad}: CRC check failed")
    print(f"{len(entries)} ZIP members passed CRC and both extra-field structure checks.")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: verify-comparator-zip.py APK")
    main(Path(sys.argv[1]))
