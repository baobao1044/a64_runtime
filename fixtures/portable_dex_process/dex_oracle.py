"""Independent fixed-fixture DEX code-item and dispatch oracle (no runtime calls)."""
import hashlib
import io
import re
import struct
from zipfile import ZIP_STORED, ZipFile

from jvm_oracle import FIX, checked, need

PINS = {
    "portable-alpha.apk": "8d293f61989abf0ef5cca5c5a9d2808dba0beb9209ee7165833a5b33d25d1d10",
    "portable-alpha-v2.apk": "190408adfd5258575a1143c65bedb1c8a4ad4ea60937eb1f7d00d2cad2e25129",
    "portable-beta.apk": "251a58d8ac7fe5b98132469186a4add50d2937e015416caf5ebb5d5227c43678",
    "portable-beta-v2.apk": "72950307b053471e4d56a1cd3a73fc2e7a016616f4c0a3e40c2e1e4401de2a05",
    "alpha-classes-dex.txt": "75b4755cdf221b4195fef210bd28e4c31cf780f91e24da339c8206608beeab4d",
    "beta-classes-dex.txt": "a1a9b6ede8ba02777d9bd2604e3f8069474828e6feaebb125308ad382fa7b0e5",
}
DEX = {
    "alpha": "fb83c60837e5a7a3409cc9bf4eafaccd485d417257cb0e3e3c99a1528af23d98",
    "beta": "fba248b03a2a58a5f35ba640c97c5c7b3133fea875fba4c22141f301b60e2492",
}
CLASS_LINE = re.compile(r"^class (L\S+;) extends (L\S+;)$")
METHOD_LINE = re.compile(r"^method@(\d+) (\S+) \(")
OP_LINE = re.compile(r"^  ([0-9a-f]{4}): ((?:[0-9a-f]{4} ?)+)\s+(\S.*)$")
INVOKE = re.compile(r"^invoke-(virtual|direct|static) \{[^}]*\}, method@(\d+) (.*)$")
SIGNATURE = re.compile(r"^(L\S+;)->([^()]+)\((I*)\)([IV])$")
OBJECT_INIT = "Ljava/lang/Object;-><init>()V"


def apk_file(variant, signed=True):
    n = f"portable-{variant}{'-v2' if signed else ''}.apk"
    return checked(FIX / n, PINS[n])


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def locate_dex(raw, expected_sha):
    with ZipFile(io.BytesIO(raw)) as archive:
        need([n for n in archive.namelist() if n.endswith(".dex")] == ["classes.dex"],
             "exactly one classes.dex required")
        member = archive.getinfo("classes.dex")
        need(member.compress_type == ZIP_STORED and 0 < member.file_size <= 65536,
             "expected bounded stored DEX")
        dex = archive.read(member)
    s, a, b = struct.unpack_from("<I22xHH", raw, member.header_offset)
    base = member.header_offset + 30 + a + b
    need(s == 0x04034b50 and raw[base:base + len(dex)] == dex and sha(dex) == expected_sha,
         "inconsistent DEX artifact")
    return base, dex


def leb(raw, off):
    accum = 0
    for bit in range(0, 35, 7):
        octet = raw[off]
        accum |= (octet & 127) << bit
        off += 1
        if not octet & 128:
            need(accum < 2**32, "unexpected uleb value")
            return accum, off
    raise AssertionError("unexpected nonterminating uleb")


def dex_method_offsets(dex):
    n, base = struct.unpack_from("<II", dex, 96)
    need(1 <= n <= 5, "unexpected fields-free class count")
    found = {}
    for i in range(n):
        pos, = struct.unpack_from("<I", dex, base + i * 32 + 24)
        sizes = []
        for _ in range(4):
            size, pos = leb(dex, pos)
            sizes.append(size)
        need(sizes[:2] == [0, 0] and sum(sizes) <= 16, "fixture has unexpected members")
        for section in sizes[2:]:
            idx = 0
            for _ in range(section):
                d, pos = leb(dex, pos)
                idx += d
                _, pos = leb(dex, pos)
                code, pos = leb(dex, pos)
                need(idx not in found and code > 0, "invalid guest method slot")
                found[idx] = code + 16
    return found


def tags(signature):
    m = SIGNATURE.fullmatch(signature)
    need(m is not None, f"unexpected fixture method: {signature}")
    cls, method, args, result = m.groups()
    return f"{cls}::{method}/{len(args)}->{'int' if result == 'I' else 'void'}"


class Listing:
    def __init__(self, variant):
        self.variant = variant
        self.archive = apk_file(variant).read_bytes()
        self.base, dex = locate_dex(self.archive, DEX[variant])
        offsets = dex_method_offsets(dex)
        self.methods = {}
        self.owners = {}
        self.ids = {}
        self.offset_by_name = {}
        name = f"{variant}-classes-dex.txt"
        pinned_text = checked(FIX / name, PINS[name]).read_text(encoding="utf-8")
        current = None
        for line in pinned_text.splitlines():
            if m := CLASS_LINE.fullmatch(line):
                self.owners[m[1]] = m[2]
            elif m := METHOD_LINE.match(line):
                current = m[2]
                ordinal = int(m[1])
                need(current not in self.methods and ordinal in offsets, "unknown DEX method code")
                self.ids[current] = ordinal
                self.offset_by_name[current] = offsets[ordinal]
                self.methods[current] = {}
            elif m := OP_LINE.fullmatch(line):
                pc = int(m[1], 16)
                words = tuple(int(word, 16) for word in m[2].split())
                self.methods[current][pc] = (words, m[3])
            else:
                need(not line or line.isspace(), "unexpected disassembly layout")
        need(set(self.ids.values()) == set(offsets), "omitted or fabricated method in listing")
        for method, ops in self.methods.items():
            cursor, flat = 0, []
            for pc, (words, _) in ops.items():
                need(pc == cursor, f"nonsequential disassembly of {method}")
                cursor += len(words)
                flat.extend(words)
            off = self.offset_by_name[method]
            need(struct.unpack_from("<I", dex, off - 4)[0] == cursor and
                 dex[off:off + cursor * 2] == struct.pack(f"<{cursor}H", *flat),
                 f"listing differs from actual code item: {method}")
        self.prefix = f"Lcom/example/portable{variant}/"
        self.entry = self.prefix + ("Entry;->run(I)I" if variant == "alpha" else "Launch;->evaluate(I)I")

    def resolve(self, receiver, declared):
        _, suffix = declared.split("->")
        owner = receiver
        for _ in self.owners:
            match = f"{owner}->{suffix}"
            if match in self.methods:
                return match
            owner = self.owners[owner]
        raise AssertionError(f"fixture virtual target missing: {declared}")

    def walk(self, x):
        """Follow known DEX branch conditions only; JVM is sole numeric result oracle."""
        path = []
        calls = []
        receiver = None

        def execute(method, depth=0):
            nonlocal receiver
            need(depth < 7, "fixture call depth exceeded")
            if method == OBJECT_INIT:
                return
            ops = self.methods[method]
            pc = 0
            first_int = x  # only two methods make branches, both against original input x.
            last_constant = None
            for _ in range(len(ops)):
                words, text = ops[pc]
                op = words[0] & 255
                following = pc + len(words)
                path.append((method, pc))
                if op == 0x22:
                    need(receiver is None, "unexpected second receiver allocation")
                    receiver = text.split(" ")[-1]
                    need(receiver in self.owners, "allocated class missing from fixture")
                elif op == 0x12:
                    four = words[0] >> 12
                    last_constant = four if four < 8 else four - 16
                elif op == 0x3b:
                    need(method == self.entry and self.variant == "alpha" and words[0] >> 8 == 1,
                         "unexpected Alpha input branch")
                    off = words[1]
                    if first_int >= 0:
                        following = pc + (off if off < 32768 else off - 65536)
                elif op == 0x34:
                    need(method == self.prefix + "Middle;->score(I)I" and last_constant == 3
                         and words[0] >> 8 == 2, "unexpected Beta input branch")
                    off = words[1]
                    if first_int < last_constant:
                        following = pc + (off if off < 32768 else off - 65536)
                elif op == 0x28:
                    off = words[0] >> 8
                    following = pc + (off if off < 128 else off - 256)
                elif op in (0x6e, 0x70, 0x71):
                    invoke = INVOKE.fullmatch(text)
                    need(invoke is not None and (invoke[3] not in self.ids or self.ids[invoke[3]] == words[1]),
                         "inconsistent compiled invoke")
                    kind, target = invoke[1], invoke[3]
                    selected = self.resolve(receiver, target) if kind == "virtual" else target
                    calls.append({
                        "kind": "constructor" if kind == "direct" else kind,
                        "caller": tags(method), "pc": pc, "declared": tags(target),
                        "selected": tags(selected), "receiver": "-" if kind == "static" else receiver,
                    })
                    execute(selected, depth + 1)
                elif op in (0x0e, 0x0f):
                    return
                else:
                    need(op in (0x0a, 0x92, 0xb2, 0xd8, 0xda), "unexpected fixture arithmetic")
                pc = following
            raise AssertionError("fixed DEX path did not return")

        execute(self.entry)
        return len(path), calls

    def mutation(self, path):
        # Change the first guest entry instruction only; no re-signing or checksum changes.
        off = self.base + self.offset_by_name[self.entry]
        raw = self.archive
        mutant = raw[:off] + bytes((raw[off] ^ 1,)) + raw[off + 1:]
        path.write_bytes(mutant)
        return {"byte_offset": off, "sha256": sha(mutant)}
