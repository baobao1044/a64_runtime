"""Verifies and runs only the project-owned PIC consumer and known providers."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile

from build import ROOT, build, provider

SHA = "7777bcd628c971e89ebbc7b036db0a51dc717a4e0b58fafea62ec18a1d41ab16"
ENTRY, GOT, OBJECT, RELA = 0x10258, 0x20318, 0x1fc, 0x240
WORDS = (0x90000081, 0xf9418c21, 0xb9400020, 0xd65f03c0)
SENTINEL = 0x70000000
BIAS_CASES = ((0x40000000, 0x40100000, 0x12345), (0x40300000, 0x40200000, 0xdeadbeef))


def expect(cond, msg):
    if not cond:
        raise ValueError(msg)


class Image:
    def __init__(self, b):
        self.b = b
        expect(b[:7] == bytes.fromhex("7f454c46020101") and
               struct.unpack_from("<HHIQ", b, 16) == (3, 183, 1, 0), "expected AArch64 ET_DYN without entry")
        off = struct.unpack_from("<Q", b, 32)[0]
        entsize, count = struct.unpack_from("<HH", b, 54)
        expect((off, entsize, count) == (64, 56, 6), "unexpected program table")
        ph = [struct.unpack_from("<IIQQQQQQ", b, off + i * entsize) for i in range(count)]
        expect([r[0] for r in ph] == [6, 1, 1, 1, 2, 0x6474e551], "unexpected program types")
        self.loads = ph[1:4]
        expect([r[1] for r in self.loads] == [4, 5, 6], "expected R/RX/RW")
        r = ph[4]
        entries = list(struct.iter_unpack("<QQ", self.read(r[3], r[5], 6)))
        self.tags = dict(entries)
        expect(len(entries) == len(self.tags) and entries[-1] == (0, 0), "invalid dynamic table")
        self.strs = self.read(self.tags[5], self.tags[10], 4)

    def read(self, addr, sz, flags):
        hits = [r for r in self.loads if r[1] == flags and r[3] <= addr and addr + sz <= r[3] + r[5]]
        expect(len(hits) == 1, "outside expected file-backed LOAD")
        off = hits[0][2] + addr - hits[0][3]
        return self.b[off:off + sz]

    def name(self, idx):
        return self.strs[idx:self.strs.index(0, idx)].decode("ascii")

    def sym(self, i):
        expect(self.tags[11] == 24, "wrong dynamic symbol entry size")
        n, typ, vis, section, addr, sz = struct.unpack("<IBBHQQ", self.read(self.tags[6] + 24 * i, 24, 4))
        return self.name(n), typ, vis, section, addr, sz


def inspect(c, p, num):
    common = {0, 4, 5, 6, 10, 11, 14}
    expect(set(c.tags) == common | {1, 7, 8, 9} and set(p.tags) == common, "unexpected dynamic tags")
    expect(c.name(c.tags[14]) == "libconsumer.so" and c.name(c.tags[1]) == p.name(p.tags[14]) == "libprovider.so",
           "incorrect SONAME or dependency")
    expect((c.tags[7], c.tags[8], c.tags[9]) == (RELA, 24, 24), "expected one RELA record")
    slot, info, addend = struct.unpack("<QQq", c.read(RELA, 24, 4))
    expect((slot, info, addend) == (GOT, (2 << 32) | 1025, 0), "wrong GLOB_DAT row")
    exp = c.sym(1)
    src = c.sym(info >> 32)
    dst = p.sym(1)
    expect(exp == ("read_imported_u32", 0x12, 0, 5, ENTRY, 16) and
           src == ("guest_imported_u32", 0x11, 0, 0, 0, 0) and
           dst == (src[0], 0x11, 0, 4, OBJECT, 4), "wrong producer/consumer symbols")
    expect(c.read(slot, 8, 6) == bytes(8), "GOT must be zero before linking")
    expect(struct.unpack("<I", p.read(dst[4], 4, 4))[0] == num, "wrong provider object value")
    expect(struct.unpack("<IIII", c.read(exp[4], 16, 5)) == WORDS, "unexpected PIC code")
    return exp[4], slot, dst[4] + addend


def emulate(c, p, num, bc, bp, poison, linked):
    import unicorn as uc
    from unicorn.arm64_const import UC_ARM64_REG_PC, UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X30
    entry, slot, target = inspect(c, p, num)
    m = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
    pages = []
    for image, bias in ((c, bc), (p, bp)):
        for _, flags, off, va, _, filesz, memsz, align in image.loads:
            expect(bias % align == 0, "misaligned image bias")
            lo = (bias + va) & ~0xfff
            hi = (bias + va + memsz + 0xfff) & ~0xfff
            m.mem_map(lo, hi - lo, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
            m.mem_write(bias + va, image.b[off:off + filesz])
            final = uc.UC_PROT_READ | (uc.UC_PROT_EXEC if flags & 1 else 0) | (uc.UC_PROT_WRITE if flags & 2 else 0)
            pages.append((lo, hi - lo, final))
    if linked:
        m.mem_write(bc + slot, struct.pack("<Q", bp + target))
    for page in pages:
        m.mem_protect(*page)

    trace, reads, faults = [], [], []

    def invalid(_, access, addr, size, _value, _data):
        faults.append((access, addr, size))
        return False

    m.hook_add(uc.UC_HOOK_CODE, lambda _, addr, size, data: trace.append(addr))
    m.hook_add(uc.UC_HOOK_MEM_READ, lambda _, access, addr, size, value, data: reads.append((addr, size)))
    m.hook_add(uc.UC_HOOK_MEM_INVALID, invalid)
    m.reg_write(UC_ARM64_REG_X0, poison)      # Not a slot, object, or any mapped address.
    m.reg_write(UC_ARM64_REG_X1, poison + 1)
    m.reg_write(UC_ARM64_REG_X30, SENTINEL)
    err = None
    try:
        m.emu_start(bc + entry, SENTINEL, count=5)
    except uc.UcError as e:
        err = e
    pc, x0, x1 = (m.reg_read(r) for r in (UC_ARM64_REG_PC, UC_ARM64_REG_X0, UC_ARM64_REG_X1))
    if linked:
        expect(err is None and not faults and pc == SENTINEL and (x0, x1) == (num, bp + target) and
               trace == [bc + entry + i * 4 for i in range(4)] and
               reads == [(bc + slot, 8), (bp + target, 4)], "linked PIC trace or value mismatch")
    else:
        expect(err and err.errno == uc.UC_ERR_READ_UNMAPPED and pc == bc + entry + 8 and
               (x0, x1) == (poison, 0) and trace == [bc + entry + i * 4 for i in range(3)] and
               reads == [(bc + slot, 8)] and faults == [(uc.UC_MEM_READ_UNMAPPED, 0, 4)],
               "unresolved GOT must fault on the third instruction")
    return {"consumer_bias": hex(bc), "provider_bias": hex(bp), "payload": num, "linked": linked,
            "initial_x0": hex(poison), "pc": hex(pc), "x0": x0, "x1": hex(x1),
            "instructions": [hex(a) for a in trace], "reads": [[hex(a), n] for a, n in reads],
            "fault": {"kind": "READ_UNMAPPED", "address": "0x0", "size": 4} if err else None}


def main():
    a = argparse.ArgumentParser(description=__doc__)
    a.add_argument("--rebuild", action="store_true")
    a.add_argument("--unicorn", action="store_true")
    a.add_argument("--json", action="store_true")
    args = a.parse_args()
    if args.json and not args.unicorn:
        a.error("--json requires --unicorn")

    path = ROOT / "libconsumer.so"
    b = path.read_bytes()
    expect(hashlib.sha256(b).hexdigest() == SHA, "unapproved fixture bytes")
    c = Image(b)
    if args.rebuild:
        with tempfile.TemporaryDirectory(prefix="arm-pic-import-repro-") as tmp:
            for n in (42, 99):
                f = Path(tmp) / f"consumer-{n}.so"
                build(f, n)
                expect(f.read_bytes() == b, "nonreproducible output")
        elf = subprocess.check_output(["llvm-readelf", "-W", "-d", "-r", "--dyn-syms", str(path)], text=True)
        expect(elf.count("R_AARCH64_GLOB_DAT") == 1 and "Shared library: [libprovider.so]" in elf and
               re.search(r"0000000000010258\s+16 FUNC.*read_imported_u32", elf), "unexpected llvm-readelf output")
    results = []
    for n in (42, 99):
        p = Image(provider(n).read_bytes())
        inspect(c, p, n)
        if args.unicorn:
            for bc, bp, poison in BIAS_CASES:
                for linked in (True, False):
                    results.append(emulate(c, p, n, bc, bp, poison, linked))
        if not args.json:
            print(f"PASS {n}: DT_NEEDED and GLOB_DAT, 16-byte PIC function"
                  + (", rebuilt identically against both providers" if args.rebuild else "")
                  + (", exact GOT and provider read traces at both placement orders" if args.unicorn else ""))
    if args.json:
        import unicorn
        print(json.dumps({"unicorn": unicorn.__version__, "cases": results}, indent=2))


if __name__ == "__main__":
    main()
