"""Verify the pinned JUMP_SLOT fixtures and execute their ARM code in Unicorn only."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile

from build import ROOT, FILES, build

SHA = dict(zip(FILES, (
    "9aa59f6544a36807ae9aacfa8b92c3563df6db4da8c3387965080871bbfb0f90",
    "95ed15da481a4a01fbe425128b294f2bc444aa9a40b3117fd23f2134f678c5ec",
    "4fa1e20a16b2cae4e2e699c158c48fca5a374b43ddb95b199ad78b170a2bb5e5",
)))
ENTRY, PLT0, STUB, FUNC, GOT, SLOT, RELA = 0x10258, 0x10270, 0x10290, 0x101fc, 0x20360, 0x20378, 0x240
CALLER_WORDS = (0xd10043ff, 0xf90007fe, 0x9400000c, 0xf94007fe, 0x910043ff, 0xd65f03c0)
PLT_WORDS = (0x90000090, 0xf941be11, 0x910de210, 0xd61f0220)
RET = 0xd65f03c0
STACK, STOP = 0x60001000, 0x70000000
BIAS = ((0x40000000, 0x40100000), (0x40300000, 0x40200000))


def check(ok, message):
    if not ok:
        raise ValueError(message)


class Elf:
    def __init__(self, name):
        b = (ROOT / name).read_bytes()
        self.b = b
        check(hashlib.sha256(b).hexdigest() == SHA[name], "not a known project-owned ELF")
        check(b[:7] == bytes.fromhex("7f454c46020101") and
              struct.unpack_from("<HHIQ", b, 16) == (3, 183, 1, 0), "expected AArch64 ET_DYN")
        offs = struct.unpack_from("<Q", b, 32)[0]
        size, cnt = struct.unpack_from("<HH", b, 54)
        check((offs, size, cnt) == (64, 56, 6), "unexpected program table")
        p = [struct.unpack_from("<IIQQQQQQ", b, offs + size * i) for i in range(cnt)]
        check([x[0] for x in p] == [6, 1, 1, 1, 2, 0x6474e551] and
              p[-1][1] == 6 and p[-1][5:7] == (0, 0), "unexpected program headers")
        self.loads = p[1:4]
        check([x[1] for x in self.loads] == [4, 5, 6], "expected R, RX, RW")
        dyn = list(struct.iter_unpack("<QQ", self.read(p[4][3], p[4][5], 6)))
        self.tags = dict(dyn)
        check(len(self.tags) == len(dyn) and dyn[-1] == (0, 0), "unexpected duplicate dynamic tag")
        self.strs = self.read(self.tags[5], self.tags[10], 4)

    def read(self, va, size, flags):
        found = [p for p in self.loads if p[1] == flags and p[3] <= va and va + size <= p[3] + p[5]]
        check(len(found) == 1, "address not in expected file-backed LOAD")
        p = found[0]
        cursor = p[2] + va - p[3]
        return self.b[cursor:cursor + size]

    def name(self, at):
        return self.strs[at:self.strs.index(0, at)].decode("ascii")

    def sym(self, i):
        check(self.tags[11] == 24, "bad DT_SYMENT")
        _, n = struct.unpack("<II", self.read(self.tags[4], 8, 4))
        check(0 <= i < n, "bad SysV dynsym index")
        at, info, vis, sect, addr, size = struct.unpack("<IBBHQQ", self.read(self.tags[6]+24*i, 24, 4))
        return self.name(at), info, vis, sect, addr, size


def inspect(c, p, number):
    common = {0, 4, 5, 6, 10, 11, 14}
    check(set(c.tags) == common | {1, 2, 3, 20, 23} and set(p.tags) == common, "unexpected dynamic tags")
    check(c.name(c.tags[14]) == "libconsumer.so" and
          c.name(c.tags[1]) == p.name(p.tags[14]) == "libprovider.so", "unexpected SONAME/NEEDED")
    check((c.tags[23], c.tags[2], c.tags[3], c.tags[20]) == (RELA, 24, GOT, 7), "not a single PLT RELA")
    slot, info, addend = struct.unpack("<QQq", c.read(c.tags[23], 24, 4))
    check((slot, info, addend) == (SLOT, (2 << 32) | 1026, 0), "wrong JUMP_SLOT row")
    cf, ref, fn = c.sym(1), c.sym(info >> 32), p.sym(1)
    check(cf == ("call_imported_u32", 0x12, 0, 5, ENTRY, 24) and
          ref == ("guest_imported_u32", 0x12, 0, 0, 0, 0) and
          fn == (ref[0], 0x12, 0, 4, FUNC, 8), "mismatched function symbols or roles")
    check(c.read(GOT, 32, 6) == bytes(24) + struct.pack("<Q", PLT0), "unbound slots differ from LLD PLT0")
    check(struct.unpack("<6I", c.read(ENTRY, 24, 5)) == CALLER_WORDS and
          struct.unpack("<4I", c.read(STUB, 16, 5)) == PLT_WORDS and
          struct.unpack("<2I", p.read(fn[4], 8, 5)) == (0x52800000 | number << 5, RET),
          "unexpected call or return instruction bytes")
    return cf[4], slot, fn[4]


def run(c, p, number, bc, bp, linked):
    import unicorn as u
    from unicorn.arm64_const import (UC_ARM64_REG_PC, UC_ARM64_REG_SP, UC_ARM64_REG_X0,
                                    UC_ARM64_REG_X16, UC_ARM64_REG_X17, UC_ARM64_REG_X19,
                                    UC_ARM64_REG_X30)
    entry, slot, target = inspect(c, p, number)
    m = u.Uc(u.UC_ARCH_ARM64, u.UC_MODE_ARM)
    pages = []
    for elf, bias in ((c, bc), (p, bp)):
        for _, flags, off, va, _, fs, ms, align in elf.loads:
            check(bias % align == 0, "misaligned image bias")
            lo = (bias + va) & ~0xfff
            hi = (bias + va + ms + 0xfff) & ~0xfff
            m.mem_map(lo, hi - lo, u.UC_PROT_READ | u.UC_PROT_WRITE)
            m.mem_write(bias + va, elf.b[off:off + fs])
            perms = u.UC_PROT_READ | (u.UC_PROT_EXEC if flags & 1 else 0) | (u.UC_PROT_WRITE if flags & 2 else 0)
            pages.append((lo, hi - lo, perms))
    if linked:
        m.mem_write(bc + slot, struct.pack("<Q", bp + target))
    for page in pages:
        m.mem_protect(*page)
    m.mem_map(STACK-4096, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    poison, saved = 0x12345 + bc, 0x1122334455667788
    for reg, val in ((UC_ARM64_REG_SP, STACK), (UC_ARM64_REG_X0, poison),
                     (UC_ARM64_REG_X19, saved), (UC_ARM64_REG_X30, STOP)):
        m.reg_write(reg, val)

    pcs, reads, faults, leaf_state = [], [], [], []

    def instruction(engine, addr, _size, _data):
        pcs.append(addr)
        if addr == bp + target:
            leaf_state.append((engine.reg_read(UC_ARM64_REG_SP), engine.reg_read(UC_ARM64_REG_X30)))

    def invalid(_, access, addr, size, _value, _data):
        faults.append((access, addr, size))
        return False

    m.hook_add(u.UC_HOOK_CODE, instruction)
    m.hook_add(u.UC_HOOK_MEM_READ, lambda _m,_a,addr,size,_v,_d: reads.append((addr, size)))
    m.hook_add(u.UC_HOOK_MEM_INVALID, invalid)
    err = None
    try:
        m.emu_start(bc + entry, STOP, count=13)
    except u.UcError as e:
        err = e
    pc, sp, x0, x16, x17, x19, lr = [m.reg_read(r) for r in (UC_ARM64_REG_PC, UC_ARM64_REG_SP,
        UC_ARM64_REG_X0, UC_ARM64_REG_X16, UC_ARM64_REG_X17, UC_ARM64_REG_X19, UC_ARM64_REG_X30)]
    prefix = [bc + entry + 4*i for i in range(3)] + [bc + STUB + 4*i for i in range(4)]
    check(x16 == bc + slot and x19 == saved and (bc + PLT0) not in pcs, "wrong PLT or modified callee-saved reg")
    if linked:
        expected = prefix + [bp + target, bp + target + 4] + [bc + entry + 4*i for i in range(3, 6)]
        check(err is None and not faults and pcs == expected and
              (pc, sp, x0, x17, lr) == (STOP, STACK, number, bp + target, STOP) and
              leaf_state == [(STACK-16, bc + entry + 12)] and
              reads == [(bc + slot, 8), (STACK - 8, 8)], "resolved trace or AAPCS64 mismatch")
    else:
        check(err is not None and err.errno == u.UC_ERR_FETCH_UNMAPPED and
              pcs == prefix and not leaf_state and (pc, sp, x0, x17, lr) ==
              (PLT0, STACK-16, poison, PLT0, bc + entry + 12) and reads == [(bc + slot, 8)] and
              faults == [(u.UC_MEM_FETCH_UNMAPPED, PLT0, 4)], "empty eager bind control must hit unmapped raw PLT0 VA")
    return {"value": number, "linked": linked, "consumer_bias": hex(bc), "provider_bias": hex(bp),
            "instructions": [hex(a) for a in pcs], "reads": [[hex(a), n] for a, n in reads],
            "provider_entry_sp_and_lr": [[hex(a), hex(b)] for a, b in leaf_state],
            "pc": hex(pc), "sp": hex(sp), "x0": x0, "x16": hex(x16), "x17": hex(x17), "lr": hex(lr),
            "fault": None if err is None else {"kind": "FETCH_UNMAPPED", "address": hex(PLT0), "size": 4}}


def main():
    a = argparse.ArgumentParser(description=__doc__)
    a.add_argument("--rebuild", action="store_true")
    a.add_argument("--unicorn", action="store_true")
    a.add_argument("--json", action="store_true")
    args = a.parse_args()
    if args.json and not args.unicorn:
        a.error("--json requires --unicorn")
    c, p42, p99 = map(Elf, FILES)
    check(len(p42.b) == len(p99.b) and
          [i for i,(x,y) in enumerate(zip(p42.b,p99.b)) if x!=y] == [0x1fc,0x1fd],
          "provider variants must differ only in MOVZ immediate")
    if args.rebuild:
        with tempfile.TemporaryDirectory(prefix="arm-function-import-repro-") as tmp:
            for n in (42, 99):
                out = Path(tmp) / str(n)
                build(out, n)
                check(all((out/f).read_bytes() == (ROOT/f).read_bytes() for f in FILES), "nonreproducible build")
        out = subprocess.check_output(["llvm-readelf","-W","-d","-r","--dyn-syms",str(ROOT/FILES[0])],text=True)
        check(out.count("R_AARCH64_JUMP_SLOT") == 1 and "Shared library: [libprovider.so]" in out,
              "external LLVM metadata mismatch")
    results = []
    for n, p in ((42,p42),(99,p99)):
        inspect(c,p,n)
        if args.unicorn:
            for (bc,bp) in BIAS:
                for linked in (True,False):
                    results.append(run(c,p,n,bc,bp,linked))
        if not args.json:
            print(f"PASS {n}: DT_NEEDED and JUMP_SLOT"
                  + (", identical rebuilds against each provider" if args.rebuild else "")
                  + (", genuine BL/PLT/BR/RET path and negative link controls at two placements" if args.unicorn else ""))
    if args.json:
        import unicorn
        print(json.dumps({"unicorn":unicorn.__version__,"cases":results},indent=2))


if __name__ == "__main__":
    main()
