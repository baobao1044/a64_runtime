"""Validate owner-controlled ELF imports, marker transfers and a valid native C reference."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile

from build import ROOT, CONSUMER, PROVIDER, build

SHA = {
    CONSUMER: "863a600d46994ecfa5963799cdf20e2b51baf92f6b67433b95900a419296b56f",
    PROVIDER: "3413b29051fbd8119fdfef1876ec84045127b853c60123bc3d5b26f2ff3d40b5",
}
ENTRY, PLT0, RELA, GOT = 0x10288, 0x102c0, 0x258, 0x203c0
MALLOC, FREE = 0x10218, 0x1021c
PLT = (0x102e0, 0x102f0)
SLOT = (0x203d8, 0x203e0)
RET_TO = (0x10298, 0x102b0)
STACK_TOP, STOP, HEAP = 0x60001000, 0x70000000, 0x1_6300_0000
BIASES = ((0x40000000, 0x40100000), (0x40300000, 0x40200000))


def check(ok, description):
    if not ok:
        raise ValueError(description)


class Elf:
    def __init__(self, name):
        self.b = b = (ROOT / name).read_bytes()
        check(hashlib.sha256(b).hexdigest() == SHA[name], "fixture digest mismatch")
        check(b[:7] == bytes.fromhex("7f454c46020101") and
              struct.unpack_from("<HHIQ", b, 16) == (3, 183, 1, 0), "expected AArch64 ET_DYN")
        off = struct.unpack_from("<Q", b, 32)[0]
        size, cnt = struct.unpack_from("<HH", b, 54)
        check((off, size, cnt) == (64, 56, 6), "unexpected PT headers")
        hdrs = [struct.unpack_from("<IIQQQQQQ", b, off + size*i) for i in range(cnt)]
        check([p[0] for p in hdrs] == [6, 1, 1, 1, 2, 0x6474e551], "unexpected PHDR types")
        self.loads = hdrs[1:4]
        check([p[1] for p in self.loads] == [4, 5, 6], "expected R/RX/RW")
        d = hdrs[4]
        records = list(struct.iter_unpack("<QQ", self.read(d[3], d[5], 6)))
        self.tags = dict(records)
        check(len(self.tags) == len(records) and records[-1] == (0, 0), "duplicate dynamic tags")
        self.strs = self.read(self.tags[5], self.tags[10], 4)

    def read(self, va, size, flags):
        hits = [p for p in self.loads if p[1] == flags and p[3] <= va and va+size <= p[3]+p[5]]
        check(len(hits) == 1, "outside intended file-backed segment")
        p = hits[0]
        i = p[2] + va-p[3]
        return self.b[i:i+size]

    def name(self, i):
        return self.strs[i:self.strs.index(0, i)].decode("ascii")

    def sym(self, i):
        _, n = struct.unpack("<II", self.read(self.tags[4], 8, 4))
        check(self.tags[11] == 24 and i < n, "symbol index out of range")
        fields = struct.unpack("<IBBHQQ", self.read(self.tags[6]+24*i, 24, 4))
        return (self.name(fields[0]), *fields[1:])


def inspect(c, p):
    common = {0, 4, 5, 6, 10, 11, 14}
    check(set(c.tags) == common | {1,2,3,20,23} and set(p.tags) == common, "unexpected dynamic tags")
    check(c.name(c.tags[14]) == CONSUMER and
          c.name(c.tags[1]) == p.name(p.tags[14]) == PROVIDER, "wrong provider identity")
    check((c.tags[23],c.tags[2],c.tags[3],c.tags[20]) == (RELA,48,GOT,7), "wrong PLT table")
    check(c.sym(1) == ("call_owned_alloc",0x12,0,5,ENTRY,56), "wrong caller entry")
    check(c.read(GOT,40,6) == bytes(24) + struct.pack("<QQ",PLT0,PLT0), "wrong starting GOT")
    for i, (va, info, addend) in enumerate(struct.iter_unpack("<QQq", c.read(RELA,48,4))):
        name, target, marker = (("malloc",MALLOC,0xd420e220),("free",FREE,0xd420e240))[i]
        check((va,info,addend) == (SLOT[i], ((2+i)<<32) | 1026, 0), "not the expected JUMP_SLOT")
        check(c.sym(info>>32) == (name,0x12,0,0,0,0) and p.sym(1+i) == (name,0x12,0,4,target,4),
              "expected distinct exact undefined import and defined RX marker")
        check(struct.unpack("<I",p.read(target,4,5))[0] == marker, "wrong BRK marker")


def marker_trace(c, p, bc, bp):
    import unicorn as u
    from unicorn.arm64_const import (UC_ARM64_REG_PC, UC_ARM64_REG_SP, UC_ARM64_REG_X0,
        UC_ARM64_REG_X9, UC_ARM64_REG_X16, UC_ARM64_REG_X17, UC_ARM64_REG_X19, UC_ARM64_REG_X30)
    m = u.Uc(u.UC_ARCH_ARM64, u.UC_MODE_ARM)
    pages = []
    for elf,bias in ((c,bc),(p,bp)):
        for _,flags,off,va,_,fs,ms,align in elf.loads:
            check(bias % align == 0, "bad bias")
            lo,hi = (bias+va)&~0xfff,(bias+va+ms+0xfff)&~0xfff
            m.mem_map(lo,hi-lo,u.UC_PROT_READ|u.UC_PROT_WRITE)
            m.mem_write(bias+va,elf.b[off:off+fs])
            perms = u.UC_PROT_READ | (u.UC_PROT_WRITE if flags&2 else 0) | (u.UC_PROT_EXEC if flags&1 else 0)
            pages.append((lo,hi-lo,perms))
    for write,fn in zip(SLOT,(MALLOC,FREE)):
        m.mem_write(bc+write,struct.pack("<Q",bp+fn))
    for page in pages:
        m.mem_protect(*page)
    m.mem_map(STACK_TOP-4096,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    m.reg_write(UC_ARM64_REG_SP,STACK_TOP)
    m.reg_write(UC_ARM64_REG_X30,STOP)
    m.reg_write(UC_ARM64_REG_X19,0xcafe)
    pcs, boundaries, memory = [], [], []

    def before(cpu, addr, _size, _data):
        if addr in (bp+MALLOC,bp+FREE):
            boundaries.append(addr)
            cpu.emu_stop()              # Neither BRK is permitted to retire.
        else:
            pcs.append(addr)

    m.hook_add(u.UC_HOOK_CODE,before)
    m.hook_add(u.UC_HOOK_MEM_READ,
               lambda _m,_a,addr,n,_v,_d: memory.append(("read",addr,n)))
    m.hook_add(u.UC_HOOK_MEM_WRITE,
               lambda _m,_a,addr,n,_v,_d: memory.append(("write",addr,n)))
    start = bc+ENTRY
    for i,target in enumerate((MALLOC,FREE)):
        m.emu_start(start,STOP,count=32)
        lr = m.reg_read(UC_ARM64_REG_X30)
        x0 = m.reg_read(UC_ARM64_REG_X0)
        check(boundaries[-1] == bp+target and m.reg_read(UC_ARM64_REG_PC) == bp+target and
              m.reg_read(UC_ARM64_REG_X16) == bc+SLOT[i] and m.reg_read(UC_ARM64_REG_X17) == bp+target and
              lr == bc+RET_TO[i] and m.reg_read(UC_ARM64_REG_SP) == STACK_TOP-16,
              "wrong modeled call target, slot, or saved return")
        if i == 0:
            check(x0 == 16 and len(pcs) == 8, "unexpected request size or malloc prefix")
            m.mem_map(HEAP,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
            m.mem_write(HEAP,b"\xc9"*16)
            m.reg_write(UC_ARM64_REG_X0,HEAP)
        else:
            check(x0 == HEAP and len(pcs) == 18 and m.reg_read(UC_ARM64_REG_X9) == 0,
                  "free did not receive exactly the live block")
            check(m.mem_read(HEAP,16) == struct.pack("<I",42)+b"\xc9"*12,
                  "guest store/load changed the wrong bytes")
            m.mem_unmap(HEAP,4096)
            # C free is void and may clobber caller-saved registers.
            m.reg_write(UC_ARM64_REG_X0,0x5555)
            m.reg_write(UC_ARM64_REG_X9,0xaaaa)
        start = lr
        m.reg_write(UC_ARM64_REG_PC,lr)
    m.emu_start(start,STOP,count=8)
    expected = ([bc+ENTRY+4*i for i in range(4)] + [bc+PLT[0]+4*i for i in range(4)] +
                [bc+ENTRY+4*i for i in range(4,10)] + [bc+PLT[1]+4*i for i in range(4)] +
                [bc+ENTRY+4*i for i in range(10,14)])
    check(pcs == expected and boundaries == [bp+MALLOC,bp+FREE], "unexpected trace")
    final = tuple(m.reg_read(r) for r in (UC_ARM64_REG_PC,UC_ARM64_REG_X0,UC_ARM64_REG_X19,
                                        UC_ARM64_REG_SP,UC_ARM64_REG_X30))
    check(final == (STOP,42,0xcafe,STACK_TOP,STOP), "bad scalar, restored frame, or saved register")
    check(memory == [
        ("write",STACK_TOP-8,8), ("read",bc+SLOT[0],8), ("write",HEAP,4), ("read",HEAP,4),
        ("write",STACK_TOP-16,4), ("read",bc+SLOT[1],8), ("read",STACK_TOP-16,4),
        ("read",STACK_TOP-8,8)], "unexpected guest memory trace")
    return {"consumer_bias":hex(bc),"provider_bias":hex(bp),"interpreted":len(pcs),
            "marker_entries":[hex(a) for a in boundaries],"retired_marker_instructions":0,
            "allocator_events":["malloc(16)","free(live allocation)"],"returned_w0":final[1],
            "retired_pcs":[hex(a) for a in pcs],"memory":[[k,hex(a),n] for k,a,n in memory]}


def native_oracle():
    with tempfile.TemporaryDirectory(prefix="owned-alloc-native-c-") as t:
        out = Path(t) / "alloc-native-ref.exe"
        subprocess.run(["clang","-O2","-std=c11","-Wall","-Wextra","-Werror","-fno-builtin",
                        ROOT/"oracle.c","-o",out],check=True)
        line = subprocess.check_output([str(out)],text=True).strip()
    check(line == "bytes=16 stored=42 loaded=42 freed=1", "native C successful path differs")
    return line


def main():
    a = argparse.ArgumentParser(description=__doc__)
    a.add_argument("--rebuild",action="store_true")
    a.add_argument("--unicorn",action="store_true")
    a.add_argument("--native-c",action="store_true")
    a.add_argument("--json",action="store_true")
    args = a.parse_args()
    c,p = Elf(CONSUMER),Elf(PROVIDER)
    inspect(c,p)
    if args.rebuild:
        with tempfile.TemporaryDirectory(prefix="owned-arm-alloc-repro-") as t:
            for n in (1,2):
                at = Path(t)/str(n)
                build(at)
                check((at/CONSUMER).read_bytes()==c.b and (at/PROVIDER).read_bytes()==p.b,"nonreproducible")
        meta = subprocess.check_output(["llvm-readelf","-W","-d","-r","--dyn-syms",str(ROOT/CONSUMER)],text=True)
        check(meta.count("R_AARCH64_JUMP_SLOT")==2 and f"Shared library: [{PROVIDER}]" in meta,
              "LLVM did not observe exact dynamic imports")
    c_line = native_oracle() if args.native_c else None
    traces = [marker_trace(c,p,*b) for b in BIASES] if args.unicorn else []
    if args.json:
        print(json.dumps({"native_c":c_line,"marker_traces":traces},indent=2))
    else:
        print("PASS: exact DT_NEEDED and two LLVM JUMP_SLOT relocations"
              + (", two identical clean builds" if args.rebuild else "")
              + (f", native C: {c_line}" if c_line is not None else "")
              + (", two Unicorn traces, 22 instructions and two distinct unretired markers each" if traces else ""))


if __name__ == "__main__":
    main()
