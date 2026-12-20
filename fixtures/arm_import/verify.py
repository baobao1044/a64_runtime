"""Verify owned ARM ELF fixtures independently; optional execution in Unicorn."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile

from build import ROOT, FILES, build

HASHES = dict(zip(FILES, (
    "2d39015cdcc925c925f478e2ad2c53e505240a8ffc5a81daac089761ae700b6c",
    "e388fef0faa9009a136d527875ca0fe0978ccf9f9471f5b6c3fc568e189cff3e",
    "90fec7a73fe38129c73d3392cc93d1b0b9506bdcd84c0bc9f771428734e771b9",
)))
FUNC, GOT, OBJ, RELA = 0x10258, 0x20320, 0x1fc, 0x240
STOP = 0x70000000
BIASES = [(0x40000000, 0x40100000), (0x40300000, 0x40200000)]
PAGE = 4096


def expect(ok, what):
    if not ok:
        raise ValueError(what)


class Elf:
    def __init__(self, name):
        self.b = (ROOT / name).read_bytes()
        b = self.b
        expect(hashlib.sha256(b).hexdigest() == HASHES[name], "hash mismatch for " + name)
        expect(b[:7] == bytes.fromhex("7f454c46020101") and
               struct.unpack_from("<HHIQ", b, 16) == (3, 183, 1, 0), "expected AArch64 ET_DYN with zero entry")
        off = struct.unpack_from("<Q", b, 32)[0]
        sz, count = struct.unpack_from("<HH", b, 54)
        expect((sz, count) == (56, 6), "unexpected program header size/count")
        ph = [struct.unpack_from("<IIQQQQQQ", b, off + i * sz) for i in range(count)]
        expect([p[0] for p in ph] == [6, 1, 1, 1, 2, 0x6474e551], "unexpected program headers")
        self.loads = ph[1:4]
        expect([p[1] for p in self.loads] == [4, 5, 6], "expected R, RX, RW segments")
        expect(ph[5][1] == 6 and ph[5][5:7] == (0, 0), "expected non-executable, empty stack record")
        dyn = ph[4]
        expect(dyn[1] == 6 and dyn[2] == self.offset(dyn[3], dyn[5], 6), "bad PT_DYNAMIC backing")
        entries = list(struct.iter_unpack("<QQ", b[dyn[2]:dyn[2] + dyn[5]]))
        self.tags = dict(entries)
        expect(len(self.tags) == len(entries) and entries[-1] == (0, 0), "unexpected dynamic duplicates")
        self.common = {0, 4, 5, 6, 10, 11, 14}
        expect(self.tags[11] == 24, "wrong symbol entry size")
        self.strings = self.read(self.tags[5], self.tags[10], 4)
        self.soname = self.str(self.tags[14])
        _, self.nsyms = struct.unpack("<II", self.read(self.tags[4], 8, 4))
        expect(self.nsyms in (2, 3), "unexpected dynamic symbols")

    def offset(self, va, size, flags):
        found = [p for p in self.loads if p[1] == flags and p[3] <= va and va + size <= p[3] + p[5]]
        expect(len(found) == 1, "VA outside desired file-backed load segment")
        p = found[0]
        return p[2] + va - p[3]

    def read(self, va, size, flags):
        off = self.offset(va, size, flags)
        return self.b[off:off+size]

    def str(self, idx):
        return self.strings[idx:self.strings.index(0, idx)].decode("ascii")

    def sym(self, idx):
        expect(0 <= idx < self.nsyms, "symbol index outside SysV hash nchain")
        name, info, other, shndx, value, size = struct.unpack(
            "<IBBHQQ", self.read(self.tags[6]+idx*24, 24, 4))
        return self.str(name), info, other, shndx, value, size


def inspect(consumer, provider, value):
    c, p = consumer, provider
    expect(set(c.tags) == c.common | {1, 7, 8, 9}, "unexpected consumer dynamic tags")
    expect(set(p.tags) == p.common and p.soname == c.str(c.tags[1]) == "libprovider.so"
           and c.soname == "libconsumer.so", "wrong SONAME or DT_NEEDED")
    expect((c.tags[7], c.tags[8], c.tags[9]) == (RELA, 24, 24), "expected exactly one RELA")
    dest, info, addend = struct.unpack("<QQq", c.read(RELA, 24, 4))
    expect((dest, info, addend) == (GOT, (2 << 32) | 1025, 0), "not the expected GLOB_DAT")
    cfunc = c.sym(1)
    expect(cfunc[:3] == ("read_imported_u32", 0x12, 0) and cfunc[3] != 0 and
           cfunc[4:] == (FUNC, 12), "wrong exported consumer function")
    cname, kind, vis, section, address, size = c.sym(info >> 32)
    expect((cname, kind, vis, section, address, size) == ("guest_imported_u32", 0x11, 0, 0, 0, 0),
           "expected undefined global object")
    pname, kind, vis, section, address, size = p.sym(1)
    expect((pname, kind, vis, address, size) == (cname, 0x11, 0, OBJ, 4) and section != 0,
           "expected defined provider symbol, with a different local index")
    expect(c.read(GOT, 8, 6) == bytes(8) and struct.unpack("<I", p.read(OBJ, 4, 4))[0] == value,
           "bad GOT initial value or provider object")
    expect(struct.unpack("<III", c.read(FUNC, 12, 5)) == (0xf9400001, 0xb9400020, 0xd65f03c0),
           "unexpected guest code")
    return cfunc[4], dest, address + addend


def oracle(c, p, value, biases, patched):
    import unicorn as uc
    from unicorn.arm64_const import UC_ARM64_REG_PC, UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X30

    fn, slot, target = inspect(c, p, value)
    engine = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
    stage = []
    for elf, bias in zip((c, p), biases):
        for _, flags, off, va, _, file_sz, mem_sz, align in elf.loads:
            expect(bias % align == 0, "incompatible bias")
            lo = (bias + va) & ~(PAGE - 1)
            hi = (bias + va + mem_sz + PAGE - 1) & ~(PAGE - 1)
            engine.mem_map(lo, hi - lo, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
            engine.mem_write(bias + va, elf.b[off:off + file_sz])
            flags_uc = (uc.UC_PROT_READ |
                        (uc.UC_PROT_WRITE if flags & 2 else 0) | (uc.UC_PROT_EXEC if flags & 1 else 0))
            stage.append((lo, hi - lo, flags_uc))
    bc, bp = biases
    if patched:
        engine.mem_write(bc + slot, struct.pack("<Q", bp + target))
    for segment in stage:
        engine.mem_protect(*segment)
    trace, faults = [], []

    def invalid(_, access, addr, size, _val, _data):
        faults.append((access, addr, size))
        return False

    engine.hook_add(uc.UC_HOOK_CODE, lambda _, addr, size, data: trace.append(addr))
    engine.hook_add(uc.UC_HOOK_MEM_INVALID, invalid)
    engine.reg_write(UC_ARM64_REG_X0, bc + slot)
    engine.reg_write(UC_ARM64_REG_X30, STOP)
    err = None
    try:
        engine.emu_start(bc + fn, STOP, count=4)
    except uc.UcError as e:
        err = e
    regs = tuple(engine.reg_read(r) for r in (UC_ARM64_REG_PC, UC_ARM64_REG_X0, UC_ARM64_REG_X1))
    if patched:
        expect(err is None and not faults and regs == (STOP, value, bp + target) and
               trace == [bc + fn, bc + fn + 4, bc + fn + 8], "resolved execution mismatch")
    else:
        expect(err and err.errno == uc.UC_ERR_READ_UNMAPPED and regs == (bc + fn + 4, bc + slot, 0)
               and trace == [bc + fn, bc + fn + 4] and faults == [(uc.UC_MEM_READ_UNMAPPED, 0, 4)],
               "unresolved zero slot must fault")
    return {"payload": value, "consumer_bias": hex(bc), "provider_bias": hex(bp), "linked": patched,
            "trace": [hex(reg) for reg in trace], "pc": hex(regs[0]), "x0": regs[1], "x1": hex(regs[2]),
            "fault": {"kind": "READ_UNMAPPED", "address": 0, "size": 4} if err else None}


def main():
    a = argparse.ArgumentParser(description=__doc__)
    a.add_argument("--rebuild", action="store_true")
    a.add_argument("--unicorn", action="store_true")
    a.add_argument("--json", action="store_true")
    args = a.parse_args()
    if args.json and not args.unicorn:
        a.error("--json requires --unicorn")
    c, p42, p99 = map(Elf, FILES)
    expect(len(p42.b) == len(p99.b) and
           [i for i, (a, b) in enumerate(zip(p42.b, p99.b)) if a != b] == [OBJ],
           "provider control must change exactly one byte")
    if args.rebuild:
        with tempfile.TemporaryDirectory(prefix="arm-import-repro-") as tmp:
            for n in (1, 2):
                out = Path(tmp) / str(n)
                build(out)
                expect(all((out / f).read_bytes() == (ROOT / f).read_bytes() for f in FILES),
                       "byte-for-byte reconstruction mismatch")
        readelf = subprocess.check_output(["llvm-readelf", "-W", "-d", "-r", "--dyn-syms", str(ROOT / FILES[0])],
                                         text=True)
        expect(readelf.count("R_AARCH64_GLOB_DAT") == 1 and "(NEEDED)" in readelf and
               "Shared library: [libprovider.so]" in readelf, "external dynamic metadata disagrees")
    traces = []
    for value, p in ((42, p42), (99, p99)):
        inspect(c, p, value)
        if args.unicorn:
            for biases in BIASES:
                for linked in (True, False):
                    traces.append(oracle(c, p, value, biases, linked))
        if not args.json:
            print(f"PASS {value}: DT_NEEDED, symbol and GLOB_DAT"
                  + (", two clean LLVM rebuilds" if args.rebuild else "")
                  + (", two distinct-bias calls + two unresolved controls" if args.unicorn else ""))
    if args.json:
        import unicorn
        print(json.dumps({"unicorn": unicorn.__version__, "cases": traces}, indent=2))


if __name__ == "__main__":
    main()
