"""Validate LLVM metadata and run only the two owned guest ELFs in Unicorn."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile

from build import ROOT, CONSUMER, PROVIDER, build

HASHES = {
    CONSUMER: "724a3b54d12e5bb45fbcdc9ef77dbc57c8558f2aa9ee28f7ce80da46e89e6c47",
    PROVIDER: "7379717fdf8eb9be140824d660f8a6419fa92c8ba792139c43b687998a5a952d",
}
ENTRY, PLT0, PLT, GOT, SLOT, RELA, FUNCTION = 0x10258, 0x10270, 0x10290, 0x20360, 0x20378, 0x240, 0x101fc
STACK_TOP, STOP = 0x60001000, 0x70000000
SRC_BASE, DST_BASE, BUFFER_SIZE = 0x61000000, 0x62000000, 8192
SRC_SHIFT, DST_SHIFT = 13, 27
SOURCE, DEST = SRC_BASE + SRC_SHIFT, DST_BASE + DST_SHIFT
INPUTS = (0, 1, 7, 37, 128, 4096)
BIASES = ((0x40000000, 0x40100000), (0x40300000, 0x40200000))


def check(ok, desc):
    if not ok:
        raise ValueError(desc)


class Elf:
    def __init__(self, name):
        self.b = b = (ROOT / name).read_bytes()
        check(hashlib.sha256(b).hexdigest() == HASHES[name], "not an owned fixture ELF")
        check(b[:7] == bytes.fromhex("7f454c46020101") and
              struct.unpack_from("<HHIQ", b, 16) == (3, 183, 1, 0), "unexpected ELF identity")
        off = struct.unpack_from("<Q", b, 32)[0]
        size, count = struct.unpack_from("<HH", b, 54)
        check((off, size, count) == (64, 56, 6), "unexpected headers")
        hdrs = [struct.unpack_from("<IIQQQQQQ", b, off + size*i) for i in range(count)]
        check([p[0] for p in hdrs] == [6, 1, 1, 1, 2, 0x6474e551], "unexpected executable layout")
        self.loads = hdrs[1:4]
        check([p[1] for p in self.loads] == [4, 5, 6], "expected R, RX, RW")
        d = hdrs[4]
        tags = list(struct.iter_unpack("<QQ", self.read(d[3], d[5], 6)))
        self.tags = dict(tags)
        check(len(self.tags) == len(tags) and tags[-1] == (0, 0), "unexpected dynamic duplicates")
        self.names = self.read(self.tags[5], self.tags[10], 4)

    def read(self, va, size, flags):
        ranges = [p for p in self.loads if p[1] == flags and p[3] <= va and va + size <= p[3] + p[5]]
        check(len(ranges) == 1, "span outside expected PT_LOAD")
        p = ranges[0]
        off = p[2] + va - p[3]
        return self.b[off:off + size]

    def name(self, i):
        return self.names[i:self.names.index(0, i)].decode("ascii")

    def symbol(self, i):
        _, count = struct.unpack("<II", self.read(self.tags[4], 8, 4))
        check(self.tags[11] == 24 and 0 <= i < count, "invalid dynamic symbol extent")
        pos, info, vis, sec, val, size = struct.unpack("<IBBHQQ", self.read(self.tags[6] + i*24, 24, 4))
        return self.name(pos), info, vis, sec, val, size


def inspect(c, p):
    common = {0, 4, 5, 6, 10, 11, 14}
    check(set(c.tags) == common | {1, 2, 3, 20, 23} and set(p.tags) == common, "unexpected tags")
    check(c.name(c.tags[14]) == CONSUMER and
          c.name(c.tags[1]) == p.name(p.tags[14]) == PROVIDER, "wrong SONAME or import library")
    check((c.tags[23], c.tags[2], c.tags[3], c.tags[20]) == (RELA, 24, GOT, 7), "wrong PLT records")
    slot, info, addend = struct.unpack("<QQq", c.read(c.tags[23], c.tags[2], 4))
    check((slot, info, addend) == (SLOT, (2 << 32) | 1026, 0), "wrong slot")
    caller, exp, imp = c.symbol(1), c.symbol(info >> 32), p.symbol(1)
    check(caller == ("call_owned_memcpy", 0x12, 0, 5, ENTRY, 24)
          and exp == ("memcpy", 0x12, 0, 0, 0, 0) and imp == (exp[0], 0x12, 0, 4, FUNCTION, 32),
          "wrong defined/undefined ELF symbols")
    check(c.read(GOT, 32, 6) == bytes(24) + struct.pack("<Q", PLT0), "unexpected initial GOT")
    check(struct.unpack("<6I", c.read(ENTRY, 24, 5)) == (
        0xd10043ff, 0xf90007fe, 0x9400000c, 0xf94007fe, 0x910043ff, 0xd65f03c0), "caller changed")
    check(struct.unpack("<4I", c.read(PLT, 16, 5)) == (
        0x90000090, 0xf941be11, 0x910de210, 0xd61f0220), "LLD PLT changed")
    check(struct.unpack("<8I", p.read(FUNCTION, 32, 5)) == (
        0xaa1f03e8, 0xeb08005f, 0x540000a0, 0x38686829, 0x38286809, 0x91000508,
        0x17fffffb, 0xd65f03c0), "C provider machine code changed")
    return caller[4], slot, imp[4]


def execute(c, p, count, bc, bp):
    import unicorn as u
    from unicorn.arm64_const import (UC_ARM64_REG_PC, UC_ARM64_REG_SP, UC_ARM64_REG_X0,
                                    UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X30)
    entry, slot, function = inspect(c, p)
    m = u.Uc(u.UC_ARCH_ARM64, u.UC_MODE_ARM)
    pages = []
    for image, bias in ((c, bc), (p, bp)):
        for _, flags, off, va, _, fs, ms, align in image.loads:
            check(bias % align == 0, "wrong load bias")
            lo = (bias + va) & ~0xfff
            hi = (bias + va + ms + 0xfff) & ~0xfff
            m.mem_map(lo, hi - lo, u.UC_PROT_READ | u.UC_PROT_WRITE)
            m.mem_write(bias + va, image.b[off:off + fs])
            perms = u.UC_PROT_READ | (u.UC_PROT_EXEC if flags & 1 else 0) | (u.UC_PROT_WRITE if flags & 2 else 0)
            pages.append((lo, hi - lo, perms))
    m.mem_write(bc + slot, struct.pack("<Q", bp + function))
    for page in pages:
        m.mem_protect(*page)

    source = bytes(((i * 71) ^ (i >> 5) ^ (i >> 8)) & 255 for i in range(BUFFER_SIZE))
    initial = b"\xa7" * BUFFER_SIZE
    for va, data in ((SRC_BASE, source), (DST_BASE, initial)):
        m.mem_map(va, len(data), u.UC_PROT_READ | u.UC_PROT_WRITE)
        m.mem_write(va, data)
    m.mem_protect(SRC_BASE, BUFFER_SIZE, u.UC_PROT_READ)
    m.mem_map(STACK_TOP - 4096, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    for reg, val in ((UC_ARM64_REG_X0, DEST), (UC_ARM64_REG_X1, SOURCE), (UC_ARM64_REG_X2, count),
                     (UC_ARM64_REG_X30, STOP), (UC_ARM64_REG_SP, STACK_TOP)):
        m.reg_write(reg, val)

    pcs, leaf, reads, writes = [], [], [], []

    def instr(cpu, addr, _size, _data):
        pcs.append(addr)
        if addr == bp + function:
            leaf.append(tuple(cpu.reg_read(r) for r in (
                UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_SP, UC_ARM64_REG_X30)))

    m.hook_add(u.UC_HOOK_CODE, instr)
    m.hook_add(u.UC_HOOK_MEM_READ, lambda _c,_a,at,size,_v,_d: reads.append((at,size)))
    m.hook_add(u.UC_HOOK_MEM_WRITE, lambda _c,_a,at,size,_v,_d: writes.append((at,size)))
    m.emu_start(bc + entry, STOP, count=6*count + 15)
    check(leaf == [(DEST, SOURCE, count, STACK_TOP-16, bc+entry+12)], "PLT changed C ABI parameters")
    check((m.reg_read(UC_ARM64_REG_PC), m.reg_read(UC_ARM64_REG_X0), m.reg_read(UC_ARM64_REG_SP),
           m.reg_read(UC_ARM64_REG_X30)) == (STOP, DEST, STACK_TOP, STOP), "wrong return pointer or frame")
    check(len(pcs) == 6*count+14 and pcs[:7] ==
          [bc+entry+4*i for i in range(3)] + [bc+PLT+4*i for i in range(4)] and
          pcs[-3:] == [bc+entry+4*i for i in range(3,6)] and (bc+PLT0) not in pcs, "wrong execution path")
    check(reads == [(bc+slot,8)] + [(SOURCE+i,1) for i in range(count)] + [(STACK_TOP-8,8)] and
          writes == [(STACK_TOP-8,8)] + [(DEST+i,1) for i in range(count)], "unexpected memory access")
    payload = source[SRC_SHIFT:SRC_SHIFT+count]
    expected = initial[:DST_SHIFT] + payload + initial[DST_SHIFT+count:]
    check(m.mem_read(SRC_BASE, BUFFER_SIZE) == source and m.mem_read(DST_BASE, BUFFER_SIZE) == expected,
          "copy or buffer guards do not match")
    return {"count":count, "consumer_bias":hex(bc), "provider_bias":hex(bp), "retired":len(pcs),
            "return_x0":hex(DEST), "provider_entry":hex(bp+function), "source_guest_va":hex(SOURCE),
            "destination_guest_va":hex(DEST), "payload_sha256":hashlib.sha256(payload).hexdigest(),
            "guard_bytes_unchanged":True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--unicorn", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    if args.json and not args.unicorn:
        parser.error("--json requires --unicorn")
    c, p = Elf(CONSUMER), Elf(PROVIDER)
    inspect(c, p)
    if args.rebuild:
        with tempfile.TemporaryDirectory(prefix="owned-memcpy-rebuild-") as tmp:
            for n in (1,2):
                out = Path(tmp) / str(n)
                build(out)
                check((out / CONSUMER).read_bytes() == c.b and (out / PROVIDER).read_bytes() == p.b,
                      "clean builds must be identical")
        meta = subprocess.check_output(["llvm-readelf","-W","-d","-r","--dyn-syms",str(ROOT/CONSUMER)],text=True)
        check(meta.count("R_AARCH64_JUMP_SLOT") == 1 and f"Shared library: [{PROVIDER}]" in meta,
              "LLVM metadata does not corroborate the expected linkage")
    results = [execute(c,p,n,*bias) for bias in BIASES for n in INPUTS] if args.unicorn else []
    if args.json:
        import unicorn
        print(json.dumps({"unicorn":unicorn.__version__,"cases":results},indent=2))
    else:
        print("PASS: one DT_NEEDED and JUMP_SLOT, exact ELF symbols"
              + (", two identical clean builds" if args.rebuild else "")
              + (f", {len(results)} genuine C-copy cases, exact memory/guard/return checks" if args.unicorn else ""))


if __name__ == "__main__":
    main()
