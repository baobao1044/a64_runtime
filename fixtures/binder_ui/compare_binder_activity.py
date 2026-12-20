"""Static DEX and source comparison for the 7M -> 7N owned fixtures.

Normalizes local indices in the disassembler's symbolic instructions. Then
independently decodes the on-disk DEX try/catch ranges for the two client
methods so equal source or equal instruction mnemonics are not the only check.
"""
import re
import runpy
import struct
import zipfile
from pathlib import Path


ROOT = Path(__file__).resolve().parent
OLD = ROOT.parent / "binder_activity"
APK = "binder-ui-v2.apk"
OLD_APK = "binder-activity-v2.apk"


def load(folder, name):
    with zipfile.ZipFile(folder / name) as z:
        return (z.read("AndroidManifest.xml"), z.read("resources.arsc"), z.read("classes.dex"))


def classes_without_activity(dex, inspect):
    listing = inspect(dex).split("class Lcom/example/binderactivity/MainActivity;", 1)[0]
    # References are symbol-resolved by each local decoder. Remove only their local
    # numeric indices and raw code words, not the register operands or constants.
    listing = re.sub(r"(?m)^  ([0-9a-f]{4}): (?:[0-9a-f]{4} +)+", r"  \1: ", listing)
    return re.sub(r"\b(method|field|string|type)@\d+ ", "", listing)


def handlers(dex):
    def u(fmt, p):
        return struct.unpack_from("<" + fmt, dex, p)
    def table(p, fmt):
        n, off = u("II", p)
        return [u(fmt, off + i*struct.calcsize("<"+fmt)) for i in range(n)]
    def leb(p, signed=False):
        value = 0
        for i in range(5):
            byte = dex[p+i]
            value |= (byte & 127) << (7*i)
            if byte < 128:
                if signed and byte & 64:
                    value -= 1 << (7*(i+1))
                return value, p+i+1
        raise ValueError("invalid LEB128 in trusted fixture")
    def text(p):
        _, start = leb(p)
        return dex[start:dex.index(0, start)].decode("ascii")
    strings = [text(o) for o, in table(56, "I")]
    types = [strings[s] for s, in table(64, "I")]
    methods = [(types[c], strings[n]) for c, _, n in table(88, "HHI")]
    found = {}
    for c, _, _, _, _, _, p, _ in table(96, "8I"):
        if types[c] != "Lcom/example/binderactivity/EchoConnection;":
            continue
        stats = []
        for _ in range(4):
            n, p = leb(p)
            stats.append(n)
        for _ in range(sum(stats[:2])):
            _, p = leb(p)
            _, p = leb(p)
        for count in stats[2:]:
            idx = 0
            for _ in range(count):
                delta, p = leb(p)
                idx += delta
                _, p = leb(p)
                code, p = leb(p)
                _, _, _, tries, _, size = u("4H2I", code)
                if not tries:
                    continue
                try_start = code + 16 + 2*size + (2 if size % 2 else 0)
                handler_start = try_start + 8*tries
                blocks = []
                for i in range(tries):
                    start, length, local_handler = u("IHH", try_start + 8*i)
                    n, h = leb(handler_start + local_handler, signed=True)
                    catches = []
                    for _ in range(abs(n)):
                        ty, h = leb(h)
                        addr, h = leb(h)
                        catches.append((types[ty], addr))
                    if n <= 0:
                        addr, h = leb(h)
                        catches.append(("*", addr))
                    blocks.append((start, start + length, catches))
                found[methods[idx][1]] = blocks
    return found


def main():
    for name in ("AndroidManifest.xml", "EchoBinder.java", "EchoConnection.java", "EchoService.java"):
        if (ROOT / "src" / name).read_bytes() != (OLD / "src" / name).read_bytes():
            raise ValueError(f"unexpected 7N source change: {name}")
    manifest, resources, dex = load(ROOT, APK)
    old_manifest, old_resources, old_dex = load(OLD, OLD_APK)
    if (manifest, resources) != (old_manifest, old_resources):
        raise ValueError("compiled manifests or resources differ")
    new_inspect = runpy.run_path(str(ROOT / "inspect_dex.py"))["inspect"]
    old_inspect = runpy.run_path(str(OLD / "inspect_dex.py"))["inspect"]
    if classes_without_activity(dex, new_inspect) != classes_without_activity(old_dex, old_inspect):
        raise ValueError("server or client DEX changed beyond renumbering")
    catches = {
        "roundTrip": [(8, 31, [("*", 46)]), (38, 46, [("*", 46)])],
        "onServiceConnected": [(2, 8, [("Landroid/os/RemoteException;", 9)])],
    }
    if handlers(dex) != catches or handlers(old_dex) != catches:
        raise ValueError("client catch ranges or targets changed")
    print("PASS: same four source files, manifest and resources; all nine Echo* methods unchanged after reference renumbering; three try items and all handlers match exactly")
    for method, blocks in catches.items():
        for start, end, entries in blocks:
            print(f"  {method} units [{start},{end}): {entries}")


if __name__ == "__main__":
    main()
