"""Positive fixture-only checks of the exact compiler output and signed host rows."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import runpy
import struct
import subprocess
import sys
import unicodedata
import xml.etree.ElementTree as ET
import zipfile

HERE = Path(__file__).resolve().parent
NFC = "Ti\u1ebfng Vi\u1ec7t \U0001f680 <&>"
NFD = "Tie\u0302\u0301ng Vie\u0323\u0302t \U0001f680 <&>"
DEX = "G\u00f5: \U0001f680 \"<&>\" '\u0111'"
BOUND = "12345678901234567890123456789012345\U0001f680Z"
WRAPPED = "12345678901234567890123456789012345\U0001f680\nZ"
COLLECTION = {"resource_nfc": (NFC, [16, 17, 23]), "layout_nfd": (NFD, [20, 21, 27]),
              "dex_literal": (DEX, [15, 16, 20]), "dex_boundary": (BOUND, [37, 38, 40])}
EXPECTED_ROWS = (NFC, NFD, DEX, WRAPPED)
LAYOUT = "res/layout/label_board.xml"
GUEST = "Lorg/a64runtime/unicodeboard/LabelBoard;"
PINNED_BASELINES = {"855f1635e6dfe4f0f1d2b6f3bde434d68b85e232",
                    "1c0fd87a0bf639eec38c3ccd8b1413e39d389b32"}


def require(ok, what):
    if not ok:
        raise ValueError(what)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def metrics(text):
    return [len(text), len(text.encode("utf-16-le")) // 2, len(text.encode("utf-8"))]


def identity(text):
    return dict(lengths=metrics(text), codepoints=[f"U+{ord(c):04X}" for c in text],
                utf8_hex=text.encode("utf-8").hex())


def utf16(text):
    return text.encode("utf-16-le")


def cesu8(text):
    # Each surrogate code unit has its own three bytes in the DEX string pool.
    units = struct.iter_unpack("<H", utf16(text))
    return "".join(chr(unit) for (unit,) in units).encode("utf-8", errors="surrogatepass")


def half(data, offset):
    return struct.unpack_from("<H", data, offset)[0]


def word(data, offset):
    return struct.unpack_from("<I", data, offset)[0]


def get_pool(raw, expected):
    require(half(raw, 0) == expected and word(raw, 4) == len(raw), "unexpected top-level resource chunk")
    pos = half(raw, 2)
    for _ in range(20):
        require(pos + 8 <= len(raw), "missing compiled resource string pool")
        ty, head, length = struct.unpack_from("<HHI", raw, pos)
        require(8 <= head <= length and pos + length <= len(raw), "invalid bounded pool chunk")
        if ty == 1:
            return raw[pos:pos + length]
        pos += length
    raise ValueError("missing compiled resource pool")


def pool_string(raw, kind, expected):
    pool = get_pool(raw, kind)
    pool_head = half(pool, 2)
    count, _, flags, offset = struct.unpack_from("<IIII", pool, 8)
    require(0 < count <= 4096 and pool_head + 4 * count <= offset <= len(pool), "unexpected small fixture pool")
    utf8 = bool(flags & 0x100)
    candidates = []
    for i in range(count):
        start = offset + word(pool, pool_head + 4 * i)
        if utf8:
            def length(p):
                v = pool[p]
                return (((v & 0x7f) << 8) | pool[p + 1], p + 2) if v & 0x80 else (v, p + 1)
            units, p = length(start)
            size, p = length(p)
            raw_text = pool[p:p + size]
            if raw_text == expected.encode("utf-8") or raw_text == cesu8(expected):
                require(units == metrics(expected)[1] and pool[p + size] == 0,
                        "compiled UTF-8 pool UTF-16 declaration differs from oracle")
                codec = "UTF-8" if raw_text == expected.encode("utf-8") else "CESU-8"
                candidates.append({"encoding": codec, "declared_utf16_units": units,
                                   "encoded_bytes": size, "index": i})
        else:
            units = half(pool, start)
            p = start + 2
            if units & 0x8000:
                units = ((units & 0x7fff) << 16) | half(pool, p)
                p += 2
            if pool[p:p + units * 2] == utf16(expected):
                require(units == metrics(expected)[1] and half(pool, p + units * 2) == 0,
                        "compiled UTF-16 pool declaration differs from oracle")
                candidates.append({"encoding": "UTF-16LE", "declared_utf16_units": units,
                                   "encoded_bytes": units * 2, "index": i})
    require(len(candidates) == 1, "expected exact fixture text exactly once in real string pool")
    return candidates[0]


def dex_literal(members, expected):
    target = cesu8(expected)
    require(target != expected.encode("utf-8"), "DEX witness misses the supplementary encoding distinction")
    matches = []
    for name, raw in members.items():
        require(raw[:4] == b"dex\n", "not a genuine D8 DEX")
        count, offset = struct.unpack_from("<II", raw, 0x38)
        require(0 < count < 4096 and offset + 4 * count <= len(raw), "unexpected small fixture DEX")
        for i in range(count):
            p = word(raw, offset + 4 * i)
            units = 0
            for k in range(5):
                value = raw[p]
                units |= (value & 127) << (7 * k)
                p += 1
                if value < 128:
                    break
            else:
                raise ValueError("invalid DEX UTF-16-length field")
            if raw[p:p + len(target) + 1] == target + b"\0":
                require(units == metrics(expected)[1], "D8 declared UTF-16 count changed")
                matches.append({"encoding": "DEX modified UTF-8", "declared_utf16_units": units,
                                "encoded_bytes": len(target), "member": name})
    require(len(matches) == 1, "expected exactly one actual D8 Unicode literal")
    return matches[0]


def archive(apk, expected_sha, expected_size):
    require(re.fullmatch(r"[0-9a-f]{64}", expected_sha or "") and
            0 < expected_size <= 2 * 1024 * 1024 and apk.stat().st_size == expected_size,
            "bad exact owned APK size or pin")
    raw = apk.read_bytes()
    require(sha(raw) == expected_sha, "owned APK bytes do not match the separate authorized pin")
    previous = runpy.run_path(str(HERE.parent / "scorekeeper_sdk" / "probe-owned-apk.py"))
    profile = previous["archive_profile"](apk)
    require(profile["status"] in ("canonical", "official-local-alignment-only")
            and profile["archive_crc_verified"] and not profile["contains_native_library"],
            f"owned ZIP preflight stopped: {profile['phase']}: {profile.get('diagnostic', '')}")
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        table = z.read("resources.arsc")
        xml = z.read(LAYOUT)
        members = {n: z.read(n) for n in z.namelist() if re.fullmatch(r"classes(?:[0-9]+)?\.dex", n)}
    require("classes.dex" in members and 1 <= len(members) <= 4, "unexpected tiny SDK DEX profile")
    witnesses = {
        "resource_nfc": pool_string(table, 2, NFC),
        "layout_nfd": pool_string(xml, 3, NFD),
        "dex_literal": dex_literal(members, DEX),
        "dex_boundary": dex_literal(members, BOUND),
    }
    for name, (text, counts) in COLLECTION.items():
        require(metrics(text) == counts, "independently authored count oracle changed")
        witnesses[name]["text"] = identity(text)
    require(NFC != NFD and unicodedata.normalize("NFD", NFC) == NFD, "test normalization pair changed")
    return ({"apk_sha256": expected_sha, "apk_bytes": expected_size, "zip_profile": profile["status"],
             "resources_member_sha256": sha(table), "layout_member_sha256": sha(xml),
             "dex_member_hashes": {n: sha(b) for n, b in members.items()},
             "compiled_unicode": witnesses}, table, xml, members)


def require_rows(frame, expected_kind):
    require(frame.kind == expected_kind and not frame.can_back and len(frame.rows) == len(EXPECTED_ROWS),
            "unexpected actual runtime frame")
    observed = tuple(row.text for row in frame.rows)
    require(observed == EXPECTED_ROWS and all(not r.button and r.action is None for r in frame.rows),
            "compiled guest emitted different text code points or activity metadata")
    require(observed[0].encode() != observed[1].encode()
            and unicodedata.normalize("NFC", observed[1]) == observed[0], "normalization was not preserved")
    parts = observed[3].split("\n")
    require(len(parts) == 2 and metrics(parts[0]) == [36, 37, 39]
            and parts[0].endswith("\U0001f680") and parts[1] == "Z", "scalar 36 wrapping changed")
    return observed


def native_worker(runtime, apk, expected_sha):
    runtime = runtime.resolve(strict=True)
    exe = runtime / "target" / "release" / "a64_runtime.exe"
    result = subprocess.run([str(exe), "apk-portable-input-verified", str(apk), expected_sha],
                            cwd=runtime, input=b"STATE\nCLOSE\n", capture_output=True, timeout=40)
    if result.returncode:
        error = re.sub(r"\b[0-9a-fA-F]{72}\b", "[redacted route]", result.stderr.decode("utf-8", "replace"))
        error = error.replace(str(runtime), "<runtime>").replace(str(apk), "<apk>")
        raise ValueError(f"unchanged signed worker stopped (exit {result.returncode}): {error[:600].strip()}")
    require(not result.stderr, "unexpected diagnostics on a successful signed worker")
    sys.path.insert(0, str(runtime / "runtime_frontend"))
    from portable_input import HEADER, read_frame

    recording = io.BytesIO(result.stdout)
    frames, bodies = [], []
    for kind in ("boot", "state"):
        at = recording.tell()
        header = HEADER.fullmatch(recording.readline(129))
        require(header and header[1].decode() == kind, "invalid real worker frame header")
        body_size = int(header[4])
        body = recording.read(body_size)
        require(len(body) == body_size and len(body.decode("utf-8")) < body_size,
                "worker frame length must count UTF-8 bytes")
        recording.seek(at)
        frame = read_frame(recording, kind)
        require_rows(frame, kind)
        bodies.append(body)
        frames.append(frame)
    require(recording.read() == b"CLOSED\n", "worker did not acknowledge CLOSE")
    require(frames[0].steps > 0 and frames[1].steps == 0 and bodies[0] == bodies[1],
            "state read changed text or retired guest instructions")
    raw_svg = bodies[0]
    require(raw_svg.count(b"&lt;&amp;&gt;") == 3 and raw_svg.count(b"&quot;") == 2
            and raw_svg.count(b"&apos;") == 2 and b"<&>" not in raw_svg,
            "actual SVG renderer did not escape literal text")
    svg = "{http://www.w3.org/2000/svg}"
    tree = ET.fromstring(raw_svg)
    groups = tree[3]
    require([row[0].text for row in groups[1:4]] == list(EXPECTED_ROWS[:3])
            and [node.text for node in groups[4]] == WRAPPED.split("\n")
            and all(node.tag == svg + "text" and len(node) == 0 for row in groups[1:] for node in row),
            "SVG cell text or XML tree changed")
    return frames[0], {"boot_dex_steps": frames[0].steps, "state_steps": frames[1].steps,
                      "framed_svg_bytes": len(raw_svg), "svg_scalars": len(raw_svg.decode()),
                      "svg_sha256": sha(raw_svg), "close_acknowledged": True,
                      "rows": [identity(r) for r in EXPECTED_ROWS]}


def tk_render(frame):
    import tkinter as tk
    from tkinter import ttk
    from window import Window

    root = tk.Tk()
    root.withdraw()
    try:
        win = Window(root)
        win.show_input_frame(frame)
        root.update_idletasks()
        widgets = win.layout_rows.winfo_children()
        shown = tuple(str(widget.cget("text")) for widget in widgets)
        require(shown == EXPECTED_ROWS and all(isinstance(w, ttk.Label) for w in widgets)
                and not win.layout_buttons and not root.winfo_viewable(),
                "actual withdrawn product text widgets changed code points")
        return {"tk": str(root.tk.call("package", "provide", "Tk")),
                "tcl": str(root.tk.call("info", "patchlevel")),
                "visible_window": False, "window_selection_used": False, "actual_label_count": len(shown),
                "rows": [identity(s) for s in shown]}
    finally:
        root.destroy()


def write(path, report):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=True)
        f.write("\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("inspect", "windows"))
    parser.add_argument("--apk", type=Path, required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--bytes", type=int, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--extract", type=Path)
    parser.add_argument("--runtime", type=Path)
    args = parser.parse_args()
    apk = args.apk.resolve(strict=True)
    report, table, xml, dex = archive(apk, args.sha256, args.bytes)
    if args.extract:
        args.extract.mkdir()
        for name, value in {"resources.arsc": table, "label_board.xml": xml, **dex}.items():
            (args.extract / name).write_bytes(value)
    if args.mode == "windows":
        require(os.name == "nt" and args.runtime, "signed Windows host worker is required")
        revision = subprocess.check_output(("git", "rev-parse", "HEAD"), cwd=args.runtime,
                                           text=True, timeout=20).strip()
        require(revision in PINNED_BASELINES, "runtime is not an exact verified public revision")
        report.update(runtime_revision=revision, signed_host_worker=True,
                      apk_selected_in_product_window=False, android_device=False, status="running")
        try:
            frame, report["worker"] = native_worker(args.runtime, apk, args.sha256)
            report["withdrawn_tk"] = tk_render(frame)
            require(sha(apk.read_bytes()) == args.sha256, "the signed fixture changed")
            report["status"] = "passed"
        except ValueError as exc:
            report.update(status="failed", reason=str(exc))
            raise
        finally:
            write(args.out, report)
    else:
        write(args.out, report)
    print(json.dumps({"mode": args.mode, **report}, ensure_ascii=True))


if __name__ == "__main__":
    try:
        main()
    except ValueError as exc:
        raise SystemExit(str(exc)) from None
