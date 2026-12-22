"""Observe ordinary PE64 metadata of this job's own Release builds; no edits."""
from collections import Counter
from hashlib import sha256
from pathlib import PureWindowsPath
import struct

MAX_IMAGE = 16 * 1024 * 1024


def need(ok, why):
    if not ok:
        raise ValueError(why)


def sha(raw):
    return sha256(raw).hexdigest()


def read_pe(raw, source_root):
    need(64 <= len(raw) <= MAX_IMAGE and raw[:2] == b"MZ", "expected bounded owned PE")
    pe = struct.unpack_from("<I", raw, 60)[0]
    need(64 <= pe <= len(raw) - 24 and raw[pe:pe + 4] == b"PE\0\0", "invalid PE signature")
    machine, count, stamp, _, _, opt_size, _ = struct.unpack_from("<HHIIIHH", raw, pe + 4)
    opt = pe + 24
    offset = opt + opt_size
    need(machine == 0x8664 and 1 <= count <= 32 and 112 <= opt_size <= 512
         and offset + 40 * count <= len(raw) and struct.unpack_from("<H", raw, opt)[0] == 0x20B,
         "expected x64 PE32+")
    number = struct.unpack_from("<I", raw, opt + 108)[0]
    need(number <= 16 and 112 + 8 * number <= opt_size, "invalid PE data directories")
    sections = []
    for i in range(count):
        name, virtual_size, va, size, loc = struct.unpack_from("<8sIIII", raw, offset + 40 * i)
        need(not size or loc + size <= len(raw), "section extent outside executable")
        sections.append((name.rstrip(b"\0").decode("ascii"), virtual_size, va, size, loc))

    def directory(i):
        return struct.unpack_from("<II", raw, opt + 112 + 8 * i) if i < number else (0, 0)

    def file_span(va, size):
        for _, _, start, raw_size, off in sections:
            delta = va - start
            if 0 <= delta and delta + size <= raw_size:
                return off + delta, off + raw_size
        raise ValueError("metadata not backed by section bytes")

    def dll(va):
        begin, end = file_span(va, 1)
        nul = raw.find(b"\0", begin, min(end, begin + 160))
        need(nul >= 0, "unexpected PE import name")
        return raw[begin:nul].decode("ascii").lower()

    imports = {}
    address, extent = directory(1)
    if address:
        need(20 <= extent <= 20 * 256, "unexpected normal import directory")
        first, _ = file_span(address, extent)
        for pos in range(first, first + extent - 19, 20):
            original, timestamp, fwd, name, thunk = struct.unpack_from("<IIIII", raw, pos)
            if not any((original, timestamp, fwd, name, thunk)):
                break
            t, limit = file_span(original or thunk, 8)
            symbols = 0
            for i in range(t, min(limit, t + 8 * 8193) - 7, 8):
                if struct.unpack_from("<Q", raw, i)[0] == 0:
                    break
                symbols += 1
            else:
                raise ValueError("unexpected import thunk extent")
            import_name = dll(name)
            need(import_name not in imports, "unexpected duplicate import descriptor")
            imports[import_name] = symbols
        else:
            raise ValueError("expected terminating import descriptor")

    delays = []
    address, extent = directory(13)
    if address:
        need(32 <= extent <= 32 * 1024, "unexpected delay-import extent")
        first, _ = file_span(address, extent)
        for pos in range(first, first + extent - 31, 32):
            row = struct.unpack_from("<8I", raw, pos)
            if not any(row):
                break
            need(row[0] == 1, "delay import without RVA descriptor")
            delays.append(dll(row[1]))
        else:
            raise ValueError("expected terminating delay-import descriptor")

    regions = [(pe + 8, pe + 12, "coff_timestamp"), (opt + 64, opt + 68, "optional_checksum")]
    entries = []
    address, extent = directory(6)
    if address:
        need(extent <= 28 * 32 and extent % 28 == 0, "unexpected debug directory extent")
        first, _ = file_span(address, extent)
        regions.append((first, first + extent, "debug_directory"))
        for at in range(first, first + extent, 28):
            _, when, major, minor, kind, size, _, off = struct.unpack_from("<IIHHIIII", raw, at)
            row = {"type": kind, "time_date_stamp_raw": when, "bytes": size, "version": [major, minor]}
            if size:
                need(off + size <= len(raw), "debug record outside executable")
                data = raw[off:off + size]
                regions.append((off, off + size, "debug_payload"))
                row["payload_sha256"] = sha(data)
                if kind == 2 and data.startswith(b"RSDS") and len(data) >= 25:
                    name = data[24:].split(b"\0", 1)[0]
                    pathname = name.decode("utf-8", errors="replace")
                    path = PureWindowsPath(pathname)
                    row.update(codeview_guid_hex=data[4:20].hex(),
                               age=struct.unpack_from("<I", data, 20)[0],
                               pdb_basename=path.name, pdb_path_bytes=len(name),
                               pdb_path_is_absolute=path.is_absolute(),
                               contains_own_checkout_path=(source_root.as_posix().lower()
                                                           in pathname.replace("\\", "/").lower()))
            entries.append(row)

    needles = {p.encode(codec).lower() for p in (str(source_root), source_root.as_posix())
               for codec in ("utf-8", "utf-16le")}
    lowered = raw.lower()
    meta = {"size_bytes": len(raw), "sha256": sha(raw), "machine": "AMD64",
            "coff_timestamp_raw": stamp, "optional_checksum": struct.unpack_from("<I", raw, opt + 64)[0],
            "static_import_dlls_and_counts": imports, "delay_import_dlls": sorted(delays),
            "debug_entries": entries, "has_repro_debug_directory_entry": any(e["type"] == 16 for e in entries),
            "own_checkout_path_occurrences": sum(lowered.count(n) for n in needles),
            "sections": {name: {"virtual_size": vs, "raw_size": size, "sha256": sha(raw[loc:loc + size])}
                         for name, vs, _, size, loc in sections}}
    return meta, regions + [(loc, loc + size, "section:" + n) for n, _, _, size, loc in sections]


def compare(a, ia, ra, b, ib, rb):
    def label(i, regions):
        return next((n for lo, hi, n in regions if lo <= i < hi), "other")
    positions = None
    if len(a) == len(b):
        positions = dict(Counter(label(i, ra) if label(i, ra) == label(i, rb) else "different_layout"
                                 for i, (x, y) in enumerate(zip(a, b)) if x != y))
    return {"exact_bytes_equal": a == b, "same_size": len(a) == len(b),
            "normalized_import_tables_equal": ia["static_import_dlls_and_counts"] == ib["static_import_dlls_and_counts"]
            and ia["delay_import_dlls"] == ib["delay_import_dlls"],
            "sections_with_changed_size_or_raw_bytes": sorted(k for k in ia["sections"].keys()
                                                             | ib["sections"].keys()
                                                             if ia["sections"].get(k) != ib["sections"].get(k)),
            "same_size_difference_byte_counts_by_region": positions,
            "coff_timestamp_equal": ia["coff_timestamp_raw"] == ib["coff_timestamp_raw"],
            "debug_entries_equal": ia["debug_entries"] == ib["debug_entries"]}
