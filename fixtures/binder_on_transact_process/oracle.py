"""Independent, fixed-fixture DEX oracle. No code is loaded from the runtime."""
from dataclasses import dataclass
import hashlib
import io
import json
from pathlib import Path
import re
import struct
from zipfile import ZIP_STORED, ZipFile

HERE = Path(__file__).resolve().parent
FIXTURE = HERE.parent / "binder_activity"
SIGNED = FIXTURE / "binder-activity-v2.apk"
UNSIGNED = FIXTURE / "binder-activity.apk"
DISASM = FIXTURE / "classes-dex.txt"
PINS = {
    SIGNED: "faf9d1f39b9eb560a5ea1519312b8b079984b041b868c0d7db3c9e4829a89177",
    UNSIGNED: "f251c515f6a7eeec2bb9fd1498dd364e64cba5e30fd8c013afe36e169cf49d45",
    DISASM: "ae84ac63ec61da7690352dd1d7ae7966ab0a8ec5484fbb21b591d6fabe0c04ed",
}
DEX_SHA256 = "85d8f9a55f274b4ba099b317a9c1c101d00919afc128c56fe4b89460022c8e89"
TOKEN = "com.example.binderactivity.IEcho"
INTERFACE_TRANSACTION = 0x5F4E5446
BINDER = "Lcom/example/binderactivity/EchoBinder;"
TRANSACT = BINDER + "->onTransact(ILandroid/os/Parcel;Landroid/os/Parcel;I)Z"
MIX = BINDER + "->mix(I)I"


def require(ok, reason):
    if not ok:
        raise AssertionError(reason)


def read_pinned(path):
    require(path.resolve(strict=True) == path and path.is_file(), f"unresolved or redirected input {path}")
    with path.open("rb") as src:
        raw = src.read(65537)
    require(0 < len(raw) <= 65536 and hashlib.sha256(raw).hexdigest() == PINS[path],
            f"incorrect fixed input {path.name}")
    return raw


def dex_in(raw):
    with ZipFile(io.BytesIO(raw)) as zf:
        require(zf.namelist().count("classes.dex") == 1, "expected one DEX")
        item = zf.getinfo("classes.dex")
        require(item.compress_type == ZIP_STORED and 0 < item.file_size <= 65536,
                "expected bounded uncompressed DEX")
        data = zf.read(item)
        require(hashlib.sha256(data).hexdigest() == DEX_SHA256, "wrong classes.dex")
    fmt = struct.Struct("<I22xHH")
    signature, name_len, extra_len = fmt.unpack_from(raw, item.header_offset)
    start = item.header_offset + fmt.size
    base = start + name_len + extra_len
    require(signature == 0x04034B50 and raw[start:start + name_len] == b"classes.dex"
            and raw[base:base + len(data)] == data, "ZIP member offset not exact")
    return base, data


@dataclass(frozen=True)
class Op:
    pc: int
    words: tuple
    text: str

    @property
    def opcode(self):
        return self.words[0] & 0xff

    @property
    def next(self):
        return self.pc + len(self.words)


METHOD_LINE = re.compile(r"^method@(\d+) (\S+) \(")
OP_LINE = re.compile(r"^  ([0-9a-f]{4}): ((?:[0-9a-f]{4} ?)+)\s+(\S.*)$")


def extract(disasm, dex, member):
    """Read method-local code units from listing and bind them to real DEX bytes."""
    number = None
    ops = []
    for line in disasm.splitlines():
        header = METHOD_LINE.match(line)
        if number is not None:
            entry = OP_LINE.match(line)
            if entry is None:
                break
            pc, words, text = entry.groups()
            pc = int(pc, 16)
            require(pc == (ops[-1].next if ops else 0), "unexpected PC discontinuity")
            ops.append(Op(pc, tuple(int(w, 16) for w in words.split()), text))
        elif header and header[2] == member:
            number = int(header[1])
    require(ops and number is not None, f"missing code for {member}")
    words = [w for op in ops for w in op.words]
    exact = struct.pack(f"<{len(words)}H", *words)
    offset = dex.find(exact)
    require(offset >= 16 and offset % 2 == 0 and dex.find(exact, offset + 1) == -1,
            f"code item was not uniquely identified in DEX: {member}")
    require(struct.unpack_from("<I", dex, offset - 4)[0] == len(words),
            f"code item length was not exact: {member}")
    return number, offset, {op.pc: op for op in ops}


def trace(operations, code, token, mix_id):
    """Follow the signed fixture's two raw relative branch offsets, not emulator output."""
    registers = {4: code}
    visited, events = [], []
    pc = 0
    handled = False
    for _ in range(len(operations)):
        op = operations[pc]
        visited.append(pc)
        pc = op.next
        opcode = op.opcode
        word = op.words[0]
        if opcode in (0x14, 0x12):   # const / const/4
            if opcode == 0x14:
                registers[word >> 8] = op.words[1] | (op.words[2] << 16)
            else:
                val = word >> 12
                registers[(word >> 8) & 15] = val - 16 if val >= 8 else val
        elif opcode in (0x32, 0x33):  # if-eq / if-ne
            left, right = (word >> 8) & 15, word >> 12
            eq = registers[left] == registers[right]
            if eq == (opcode == 0x32):
                offset = op.words[1]
                pc = op.pc + (offset - 65536 if offset >= 32768 else offset)
        elif opcode == 0x6e:        # typed invoke-virtual
            method = op.text.split("->")[-1].split("(")[0]
            require(method in ("enforceInterface", "readInt", "writeNoException", "writeInt",
                               "writeString"), "unexpected virtual invocation")
            events.append(method)
            if method == "enforceInterface" and token != TOKEN:
                break
        elif opcode == 0x71:        # invoke-static mix from this actual method id
            require(op.words[1] == mix_id, "unexpected static target")
            events.append("mix")
        elif opcode == 0x6f:        # Binder base onTransact fallback
            require("Landroid/os/Binder;->onTransact(" in op.text, "wrong superclass target")
            events.append("super")
        elif opcode == 0x0f:        # return
            handled = events and ("writeInt" in events or "writeString" in events)
            break
        else:
            require(opcode in (0x1a, 0x0a), f"unexpected fixture opcode {opcode:02x}")
    else:
        raise AssertionError("fixture path did not terminate")
    return {"pcs": visited, "events": events, "handled": bool(handled)}


def inspect_fixture():
    raw = read_pinned(SIGNED)
    read_pinned(UNSIGNED)
    disasm = read_pinned(DISASM).decode("utf-8")
    base, dex = dex_in(raw)
    transact_id, transact_offset, transact = extract(disasm, dex, TRANSACT)
    mix_id, _, mix = extract(disasm, dex, MIX)
    require(list(mix) == [0, 2] and mix[0].opcode == 0xd8 and mix[2].opcode == 0x0f,
            "unexpected compiled mix instructions")
    addend = mix[0].words[1] >> 8
    require(addend == 7, "unexpected literal in compiled mix")
    paths = {
        "handled": trace(transact, 1, TOKEN, mix_id),
        "wrong_interface": trace(transact, 1, "wrong.descriptor", mix_id),
        "missing_interface": trace(transact, 1, None, mix_id),
        "wrong_code": trace(transact, 2, TOKEN, mix_id),
        "descriptor": trace(transact, INTERFACE_TRANSACTION, None, mix_id),
    }
    require(paths["handled"]["events"] == ["enforceInterface", "readInt", "writeNoException",
                                           "mix", "writeInt"], "compiled protocol changed")
    require(paths["wrong_code"]["events"] == ["super"] and paths["descriptor"]["events"] == ["writeString"],
            "compiled other-code branch changed")
    for key in ("missing_interface", "wrong_interface"):
        require(paths[key]["events"] == ["enforceInterface"] and not paths[key]["handled"],
                "bad token reached a Parcel reply method")
    return {"on_transact_method_id": transact_id, "mix_method_id": mix_id, "paths": paths,
            "mix_pcs": list(mix), "mix_addend": addend,
            "on_transact_apk_offset": base + transact_offset,
            "fixed_inputs_sha256": {p.name: digest for p, digest in PINS.items()}}, raw


def tamper_copy(raw, info, path):
    """Flip one owned code byte without signing. Never modify the canonical file."""
    require(path.resolve().parent.parent == HERE and not path.exists(),
            "tamper control path must be a new file inside this probe's temp directory")
    offset = info["on_transact_apk_offset"]
    changed = raw[:offset] + bytes([raw[offset] ^ 1]) + raw[offset + 1:]
    path.write_bytes(changed)
    return {"apk_offset": offset, "sha256": hashlib.sha256(changed).hexdigest()}


if __name__ == "__main__":
    print(json.dumps(inspect_fixture()[0], indent=2))
