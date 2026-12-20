"""Pinned 7N DEX opinion independent of the Windows guest runtime."""
import hashlib
import io
import json
from pathlib import Path
import runpy
import struct
from zipfile import ZIP_STORED, ZipFile

HERE = Path(__file__).resolve().parent
FIXTURE = HERE.parent / "binder_ui"
SIGNED = FIXTURE / "binder-ui-v2.apk"
UNSIGNED = FIXTURE / "binder-ui.apk"
LISTING = FIXTURE / "classes-dex.txt"
CONTROL_OLD = HERE.parent / "binder_activity" / "binder-activity-v2.apk"
PINS = {
    SIGNED: "74a50fcc9adb71aba304c672c4892e4e7f49f4cda0a7e8ddb83d39b09f8dfe16",
    UNSIGNED: "4d5990423a904d67d8a900825c3852a22aa83d00d34d509c32dfd701e0104f42",
    LISTING: "de519a540698cd97cdcc74e165276adc2d30d34a6819f2a4cfcb5451072794f1",
    CONTROL_OLD: "faf9d1f39b9eb560a5ea1519312b8b079984b041b868c0d7db3c9e4829a89177",
}
DEX_PIN = "8d22952f6034cfbf2e9474fd09dbe3f2d3fdcd39b0e592c93430e0970203bf70"
PREV = runpy.run_path(str(HERE.parent / "binder_on_transact_process" / "oracle.py"))
require = PREV["require"]
extract = PREV["extract"]
ACTIVITY = "Lcom/example/binderactivity/MainActivity;"
CONNECTION = "Lcom/example/binderactivity/EchoConnection;"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read_pin(path):
    require(path.resolve(strict=True) == path and path.is_file(), "unresolved input")
    with path.open("rb") as stream:
        payload = stream.read(65537)
    require(0 < len(payload) <= 65536 and sha(payload) == PINS[path], f"wrong pin for {path.name}")
    return payload


def read_dex(raw):
    with ZipFile(io.BytesIO(raw)) as archive:
        require(archive.namelist().count("classes.dex") == 1, "expected one classes.dex")
        member = archive.getinfo("classes.dex")
        require(member.compress_type == ZIP_STORED and 0 < member.file_size <= 65536,
                "expected a bounded stored DEX")
        dex = archive.read(member)
    off = member.header_offset
    sig, name, extra = struct.unpack_from("<I22xHH", raw, off)
    name_start = off + 30
    base = name_start + name + extra
    require(sig == 0x04034B50 and raw[name_start:name_start + name] == b"classes.dex" and
            raw[base:base + len(dex)] == dex and sha(dex) == DEX_PIN,
            "DEX provenance or stored member offset changed")
    return base, dex


def signed_i8(val):
    return val if val < 128 else val - 256


def inspect():
    raw = read_pin(SIGNED)
    read_pin(UNSIGNED)
    read_pin(CONTROL_OLD)
    listing = read_pin(LISTING).decode("utf-8")
    base, dex = read_dex(raw)
    tables = {}
    for name, member in (
        ("click", ACTIVITY + "->onClick(Landroid/view/View;)V"),
        ("render", ACTIVITY + "->render()V"),
        ("create", ACTIVITY + "->onCreate(Landroid/os/Bundle;)V"),
        ("connected", CONNECTION + "->onServiceConnected(Landroid/content/ComponentName;Landroid/os/IBinder;)V"),
        ("disconnected", CONNECTION + "->onServiceDisconnected(Landroid/content/ComponentName;)V"),
        ("mix", "Lcom/example/binderactivity/EchoBinder;->mix(I)I"),
    ):
        tables[name] = extract(listing, dex, member)
    render_id, _, render = tables["render"]
    _, click_offset, click = tables["click"]
    _, _, create = tables["create"]
    _, _, connect = tables["connected"]
    _, _, disco = tables["disconnected"]
    _, _, mix = tables["mix"]
    require(tuple(op.opcode for op in click.values()) == (0x52, 0xd8, 0x59, 0x70, 0x0e)
            and click[0].words[1] == click[4].words[1] == 5
            and click[6].words[1] == render_id, "unexpected click body")
    require(tuple(op.opcode for op in render.values()) == (0x54, 0x54, 0x52, 0x52, 0xb0, 0x71, 0x0c,
                                                          0x6e, 0x0e)
            and [render[pc].words[1] for pc in (0, 2, 4, 6)] == [3, 4, 2, 5]
            and "Ljava/lang/Integer;->toString(I)" in render[9].text
            and "Landroid/widget/Button;->setText(" in render[13].text,
            "unexpected field-to-render flow")
    require([create[p].words[1] for p in (0xa, 0xf, 0x23, 0x26)] == [18, 34, 30, render_id]
            and "->setOnClickListener(" in create[0xa].text
            and "->setContentView(" in create[0xf].text
            and "->bindService(" in create[0x23].text, "unexpected setup call order")
    require(connect[0].words[0] == 0x0113 and connect[6].words[1] == render[4].words[1]
            and disco[0].words == (0x0112,) and disco[1].words[1] == render[4].words[1]
            and mix[0].opcode == 0xd8, "same lastReply field or known mix body not proven")
    seed16 = connect[0].words[1]
    seed = seed16 if seed16 < 32768 else seed16 - 65536
    delta = signed_i8(mix[0].words[1] >> 8)
    increment = signed_i8(click[2].words[1] >> 8)
    # Code-unit address 2, second little-endian word, high byte of add-int/lit8.
    click_literal_offset = base + click_offset + 2 * click[2].pc + 3
    require(raw[click_literal_offset] == increment == 1, "unexpected one-byte tamper point")
    return {
        "sha256": {path.name: checksum for path, checksum in PINS.items()},
        "classes_dex_sha256": DEX_PIN,
        "method_ids": {n: f[0] for n, f in tables.items()},
        "pcs": {n: list(f[2]) for n, f in tables.items()},
        "callback_request_literal": seed, "mix_addend": delta,
        "callback_result": seed + delta, "disconnected_value": disco[0].words[0] >> 12,
        "click_increment": increment, "changed_literal_offset": click_literal_offset,
    }, raw


def mutate(raw, oracle, target):
    require(target.resolve().parent.parent == HERE and not target.exists(),
            "expected a new probe-owned temporary file")
    at = oracle["changed_literal_offset"]
    modified = raw[:at] + bytes((raw[at] + 1,)) + raw[at + 1:]
    target.write_bytes(modified)
    return {"apk_byte_offset": at, "original_byte": raw[at], "tampered_byte": raw[at] + 1,
            "sha256": sha(modified)}


if __name__ == "__main__":
    print(json.dumps(inspect()[0], indent=2))
