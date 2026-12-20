"""Fixed APK oracle: derive callback and round-trip PCs from signed DEX, not Rust."""
import hashlib
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
BASE = runpy.run_path(str(HERE.parent / "binder_on_transact_process" / "oracle.py"))
SIGNED, UNSIGNED = BASE["SIGNED"], BASE["UNSIGNED"]
TOKEN = BASE["TOKEN"]
require = BASE["require"]
CLIENT = "Lcom/example/binderactivity/EchoConnection;"
CONNECTED = CLIENT + "->onServiceConnected(Landroid/content/ComponentName;Landroid/os/IBinder;)V"
DISCONNECTED = CLIENT + "->onServiceDisconnected(Landroid/content/ComponentName;)V"
ROUND_TRIP = CLIENT + "->roundTrip(Landroid/os/IBinder;I)I"
REMOTE = "Landroid/os/RemoteException;"


def leb(data, off, signed=False):
    out = 0
    for shift in range(0, 35, 7):
        byte = data[off]
        off += 1
        out |= (byte & 127) << shift
        if not (byte & 128):
            if signed and (byte & 64):
                out -= 1 << (shift + 7)
            require(-2**31 <= out <= 2**32 - 1, "invalid fixed-fixture LEB")
            return out, off
    raise AssertionError("unterminated fixed-fixture LEB")


def type_name(dex, index):
    nstring, so, ntype, to = struct.unpack_from("<IIII", dex, 56)
    require(0 <= index < ntype, "bad type index")
    str_index, = struct.unpack_from("<I", dex, to + index * 4)
    require(0 <= str_index < nstring, "bad string index")
    str_offset, = struct.unpack_from("<I", dex, so + str_index * 4)
    units, start = leb(dex, str_offset)
    end = dex.index(0, start)
    raw = dex[start:end].decode("ascii")
    require(len(raw) == units, "fixed descriptor length mismatch")
    return raw


def read_tries(dex, code, ops):
    regs, ins, outs, count, debug, units = struct.unpack_from("<HHHHII", dex, code - 16)
    require(count <= 8 and units == list(ops.values())[-1].next,
            "unexpected fixed code item bounds")
    if not count:
        return []
    tries_start = code + 2 * units + 2 * (units % 2)
    handlers_start = tries_start + 8 * count
    handlers_count, cursor = leb(dex, handlers_start)
    require(0 < handlers_count <= 8, "unexpected fixed handler count")
    handlers = {}
    for _ in range(handlers_count):
        offset = cursor - handlers_start
        size, cursor = leb(dex, cursor, signed=True)
        require(-8 <= size <= 8, "unexpected fixed typed handler count")
        typed = {}
        for _ in range(abs(size)):
            dex_type, cursor = leb(dex, cursor)
            addr, cursor = leb(dex, cursor)
            require(addr in ops, "typed exception handler not an instruction")
            typed[type_name(dex, dex_type)] = addr
        catch_all = None
        if size <= 0:
            catch_all, cursor = leb(dex, cursor)
            require(catch_all in ops, "catch-all not an instruction")
        handlers[offset] = (typed, catch_all)
    out = []
    for off in range(tries_start, handlers_start, 8):
        start, length, handler = struct.unpack_from("<IHH", dex, off)
        end = start + length
        require(start in ops and (end in ops or end == units) and start < end,
                "try item range not bounded by instruction starts")
        typed, catch_all = handlers[handler]
        out.append({"start": start, "end": end, "typed": typed, "catch_all": catch_all})
    return out


def catch(tries, throw_pc, kind):
    active = [e for e in tries if e["start"] <= throw_pc < e["end"]]
    require(len(active) <= 1, "unexpected overlapping try ranges")
    if not active:
        return None
    return active[0]["typed"].get(kind, active[0]["catch_all"])


def called(op):
    return op.text.split("->")[-1].split("(")[0]


def trace(ops, tries, mode):
    """Walk code-unit PCs through the signed method, following its encoded handlers."""
    path, events = [], []
    pc = 0
    for _ in range(len(ops)):
        op = ops[pc]
        path.append(pc)
        following = op.next
        if op.opcode in (0x6e, 0x70, 0x71, 0x72):
            event = called(op)
            events.append(event)
            injected = (
                (mode == "callback_remote" and event == "roundTrip")
                or (mode == "remote_after_transact" and event == "transact")
                or (mode == "remote_in_read_exception" and event == "readException")
            )
            if injected:
                handler = catch(tries, pc, REMOTE)
                require(handler is not None, "fixture does not protect expected call")
                following = handler
        elif op.opcode == 0x38:
            require(op.text.startswith("if-eqz "), "unexpected conditional")
            if mode == "transact_false":
                offset = op.words[1]
                following = pc + (offset - 65536 if offset >= 32768 else offset)
        elif op.opcode == 0x27:
            events.append("throw")
            handler = catch(tries, pc, REMOTE)
            if handler is None:
                break
            following = handler
        elif op.opcode == 0x59:
            require("->lastReply:I" in op.text and op.words[1] == 2,
                    "wrong guest lastReply field")
            events.append("storeLastReply")
        elif op.opcode in (0x0e, 0x0f):
            events.append("return")
            break
        else:
            require(op.opcode in (0x0a, 0x0c, 0x0d, 0x12, 0x13, 0x1a, 0x22),
                    f"unexpected fixed opcode {op.opcode:02x}")
        pc = following
    else:
        raise AssertionError("fixture reference path did not terminate")
    return {"pcs": path, "events": events}


def inspect_fixture():
    info, raw = BASE["inspect_fixture"]()
    apk_base, dex = BASE["dex_in"](raw)
    disasm = BASE["read_pinned"](BASE["DISASM"]).decode("utf-8")
    client_ids, tries, ops, offsets = {}, {}, {}, {}
    for key, method in (("connect", CONNECTED), ("disconnect", DISCONNECTED), ("roundtrip", ROUND_TRIP)):
        n, offset, instructions = BASE["extract"](disasm, dex, method)
        client_ids[key] = n
        ops[key] = instructions
        offsets[key] = offset
        tries[key] = read_tries(dex, offset, instructions)

    initial_load = ops["connect"][0]
    roundtrip_call = ops["connect"][2]
    reset_load = ops["disconnect"][0]
    require(initial_load.words[0] == 0x0113 and roundtrip_call.words[1] == client_ids["roundtrip"],
            "unexpected callback literal load or roundTrip target")
    guessed = initial_load.words[1]
    seed = guessed - 65536 if guessed >= 32768 else guessed
    require(reset_load.words[0] == 0x0112, "disconnect does not load zero")
    expected_reset = (reset_load.words[0] >> 12) & 15

    # The success path's two recycle instructions use different registers.
    # Validate receivers and types from the packed 35c call-register words.
    trip = ops["roundtrip"]
    cleanup = (trip[0x1f], trip[0x22], trip[0x2f], trip[0x32])
    require(tuple(op.words[2] for op in cleanup) == (1, 0, 1, 0)
            and all(called(op) == "recycle" and op.words[1] == 11 for op in cleanup),
            "try/finally does not recycle both distinct Parcel handles")

    paths = {}
    for name, method, mode in (
        ("connect", "connect", "normal"),
        ("connect_remote", "connect", "callback_remote"),
        ("disconnect", "disconnect", "normal"),
        ("roundtrip", "roundtrip", "normal"),
        ("roundtrip_false", "roundtrip", "transact_false"),
        ("roundtrip_remote", "roundtrip", "remote_after_transact"),
        ("roundtrip_reply_exception", "roundtrip", "remote_in_read_exception"),
    ):
        paths[name] = trace(ops[method], tries[method], mode)
    require(paths["connect"]["events"] == ["roundTrip", "storeLastReply", "return"]
            and paths["disconnect"]["events"] == ["storeLastReply", "return"]
            and paths["connect_remote"]["events"] == ["roundTrip", "<init>", "throw"],
            "compiled callback paths changed")
    require(paths["roundtrip"]["events"] == ["obtain", "obtain", "writeInterfaceToken", "writeInt",
                                             "transact", "readException", "readInt", "recycle", "recycle",
                                             "return"], "compiled roundTrip path changed")
    for kind in ("roundtrip_false", "roundtrip_remote", "roundtrip_reply_exception"):
        require(paths[kind]["events"][-3:] == ["recycle", "recycle", "throw"],
                "negative reference path does not perform both finally calls")

    return {
        "fixed_inputs_sha256": info["fixed_inputs_sha256"],
        "method_ids": client_ids,
        "tries": tries, "guest_seed": seed, "reset_value": expected_reset,
        "mix_addend": info["mix_addend"], "paths": paths,
        "mix_server_pcs": info["paths"]["handled"]["pcs"],
        "callback_literal_apk_offset": apk_base + offsets["connect"] + 2,
    }, raw


def wrapped(value, oracle):
    return (value + oracle["mix_addend"] + 2**31) % 2**32 - 2**31


def tamper_literal(raw, oracle, copy):
    require(copy.resolve().parent.parent == HERE and not copy.exists(), "expected probe-owned copy")
    at = oracle["callback_literal_apk_offset"]
    old = raw[at]
    require(old == oracle["guest_seed"] and old < 255, "expected positive fixture byte")
    tampered = raw[:at] + bytes((old + 1,)) + raw[at + 1:]
    copy.write_bytes(tampered)
    return {"apk_offset": at, "old_low_byte": old, "new_low_byte": old + 1,
            "sha256": hashlib.sha256(tampered).hexdigest()}


if __name__ == "__main__":
    print(json.dumps(inspect_fixture()[0], indent=2))
