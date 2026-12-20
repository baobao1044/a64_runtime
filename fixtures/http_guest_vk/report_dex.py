"""Inspect the two literal payloads, method IDs, and instruction words of the owned DEX file."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import zlib

ROOT = Path(__file__).resolve().parent
REQUEST = b"GET /probe HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n"
HEADER = b"HTTP/1.0 200 OK\r\nContent-Length: 1\r\n\r\n"
TARGET = "Lcom/example/httpfixture/HttpProbe;->exchange()I"


def check(data):
    def u16(off):
        return struct.unpack_from("<H", data, off)[0]

    def u32(off):
        return struct.unpack_from("<I", data, off)[0]

    def uleb(off):
        value = 0
        for shift in range(0, 35, 7):
            byte = data[off]
            off += 1
            value |= (byte & 127) << shift
            if not byte & 128:
                return value, off
        raise ValueError("oversized ULEB128 in owned DEX")

    if not (data[:8] == b"dex\n035\0" and len(data) == u32(32)
            and hashlib.sha1(data[32:]).digest() == data[12:32]
            and zlib.adler32(data[12:]) == u32(8) and u32(96) == 1):
        raise ValueError("unexpected D8 envelope")
    strings, types, protos, methods = (u32(off) for off in (60, 68, 76, 92))
    names = []
    for index in range(u32(56)):
        size, off = uleb(u32(strings + index * 4))
        name = data[off:off + size].decode("ascii")
        if data[off + size] != 0:
            raise ValueError("expected ASCII fixture strings")
        names.append(name)

    def typ(i):
        return names[u32(types + i * 4)]

    def proto(i):
        off = protos + i * 12
        ret, params = typ(u32(off + 4)), u32(off + 8)
        argv = (typ(u16(params + 4 + 2 * j)) for j in range(u32(params))) if params else ()
        return "(" + "".join(argv) + ")" + ret

    ids = []
    for i in range(u32(88)):
        cl, sig, name = struct.unpack_from("<HHI", data, methods + i * 8)
        ids.append(typ(cl) + "->" + names[name] + proto(sig))
    off = u32(u32(100) + 24)
    fields = []
    for _ in range(4):
        n, off = uleb(off)
        fields.append(n)
    for _ in range(sum(fields[:2])):
        _, off = uleb(off)
        _, off = uleb(off)
    proof = None
    for count in fields[2:]:
        i = 0
        for _ in range(count):
            delta, off = uleb(off)
            i += delta
            access, off = uleb(off)
            code, off = uleb(off)
            if ids[i] != TARGET:
                continue
            regs, incoming, outgoing, tries, _, size = struct.unpack_from("<HHHHII", data, code)
            insns = code + 16
            raw = data[insns:insns + 2 * size]
            if proof is not None or access != 9 or tries or incoming or len(raw) != size * 2:
                raise ValueError("unexpected method frame")
            payloads = {}
            for title, expect in (("request", REQUEST), ("response_header", HEADER)):
                expected = struct.pack("<HHI", 0x0300, 1, len(expect)) + expect
                pos = raw.find(expected)
                if pos < 0 or pos % 4 != 0 or raw.count(expected) != 1:
                    raise ValueError(f"missing exact byte array literal: {title}")
                payloads[title] = {"pc": pos // 2, "bytes": len(expect), "hex": expect.hex()}
            proof = {"method_index": i, "registers": regs, "incoming_words": incoming,
                     "outgoing_words": outgoing, "try_blocks": tries, "code_units": size,
                     "literal_arrays": payloads,
                     "words": [f"{word:04x}" for word in struct.unpack(f"<{size}H", raw)]}
    if proof is None:
        raise ValueError("missing owned HTTP probe method")
    return {"scope": "static DEX contents only; no instructions or TCP executed", "target": TARGET,
            "dex_sha256": hashlib.sha256(data).hexdigest(), "method_ids": ids,
            "string_ids": names, "exchange": proof}


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--record", action="store_true")
    a = cli.parse_args()
    report = json.dumps(check((ROOT / "classes.dex").read_bytes()), indent=2) + "\n"
    if a.record:
        (ROOT / "dex-proof.json").write_text(report, encoding="utf-8")
    print(report)