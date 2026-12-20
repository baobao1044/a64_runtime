"""Inspect the owned ELF and verify architectural TPIDR_EL0 in Unicorn."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile

from build import ROOT, FILES, build

DIGESTS = dict(zip(FILES, (
    "f338cb5a32c31ef19c2b0b6613b56be4655f2b789ba100be71c5b5d7ab6b9662",
    "580f02af4bf48e0578f75219ce48f09dbdd40a7b1e81caa90d6d337918e4f4ab",
    "b91446d53c6ba337f83389d8dd9319878f4b49b1d23a7cbc9f1cf61dfaba0ff7",
)))
ENTRY, RETURN = 0x420000, 0x70000000
A, B = 0x1_5000_0040, 0x2_6000_0080
WORDS = (0xd53bd040, 0xb9400000, 0xd65f03c0)


def check(ok, what):
    if not ok:
        raise ValueError(what)


def inspect(blobs):
    for f, b in blobs.items():
        check(hashlib.sha256(b).hexdigest() == DIGESTS[f], "unknown fixture bytes")
    elf = blobs[FILES[0]]
    check(elf[:7] == bytes.fromhex("7f454c46020101") and struct.unpack_from("<HHIQ",elf,16) ==
          (2,183,1,ENTRY), "expected AArch64 ET_EXEC")
    phoff = struct.unpack_from("<Q",elf,32)[0]
    entsize,n = struct.unpack_from("<HH",elf,54)
    check((phoff,entsize,n) == (64,56,1), "exactly one PT_LOAD, no PT_TLS")
    kind,flags,off,va,pa,fsz,msz,align = struct.unpack_from("<IIQQQQQQ",elf,phoff)
    check((kind,flags,off,va,pa,fsz,msz,align) == (1,5,0x1000,ENTRY,ENTRY,12,12,4096),
          "unexpected RX LOAD")
    shoff = struct.unpack_from("<Q",elf,40)[0]
    shsize,shnum,_ = struct.unpack_from("<HHH",elf,58)
    check((shsize,shnum) == (64,3), "unexpected section table")
    sections = [struct.unpack_from("<IIQQQQIIQQ", elf,shoff+i*shsize) for i in range(shnum)]
    check([s[1] for s in sections] == [0,1,3] and all((s[2] & 0x400)==0 for s in sections),
          "unexpected TLS, relocation, or dynamic sections")
    code = elf[off:off+fsz]
    check(struct.unpack("<III",code) == WORDS, "unexpected instruction words")
    for v in (42,99):
        check(struct.unpack("<IIQ",blobs[f"tls{v}.bin"]) == (v,0xfedcba98,0x1122334455667788),
              "TLS record contents mismatch")
    return code


def new_context(code, variants, records, selected):
    import unicorn as u
    from unicorn.arm64_const import (UC_ARM64_REG_X0, UC_ARM64_REG_X30,
                                    UC_ARM64_REG_TPIDR_EL0, UC_ARM64_REG_TPIDRRO_EL0)
    m = u.Uc(u.UC_ARCH_ARM64,u.UC_MODE_ARM)
    m.mem_map(ENTRY,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    m.mem_write(ENTRY,code)
    m.mem_protect(ENTRY,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    for addr, value in zip((A,B), variants):
        page = addr & ~0xfff
        m.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
        m.mem_write(addr,records[value])
        m.mem_protect(page,4096,u.UC_PROT_READ)
    other = B if selected == A else A
    m.reg_write(UC_ARM64_REG_TPIDR_EL0,selected)
    m.reg_write(UC_ARM64_REG_TPIDRRO_EL0,other)
    m.reg_write(UC_ARM64_REG_X0,0xdecafbad12345678)
    m.reg_write(UC_ARM64_REG_X30,RETURN)
    return m


def execute(m, pointer, expect, budget):
    import unicorn as u
    from unicorn.arm64_const import (UC_ARM64_REG_PC, UC_ARM64_REG_X0,
                                    UC_ARM64_REG_TPIDR_EL0, UC_ARM64_REG_TPIDRRO_EL0)
    pc_trace, reads = [], []
    m.hook_add(u.UC_HOOK_CODE,lambda c,pc,_s,_d: pc_trace.append((pc,c.reg_read(UC_ARM64_REG_X0))))
    m.hook_add(u.UC_HOOK_MEM_READ,lambda _c,_a,at,n,_v,_d: reads.append((at,n)))
    m.emu_start(ENTRY,RETURN,count=budget)
    pc = m.reg_read(UC_ARM64_REG_PC)
    check(pc_trace == [(ENTRY,0xdecafbad12345678),(ENTRY+4,pointer),(ENTRY+8,expect)][:budget],
          "MRS did not produce the selected numeric guest address")
    check(m.reg_read(UC_ARM64_REG_X0) == expect and reads == [(pointer,4)],
          "wrong width, address, or resulting register")
    check(pc == (RETURN if budget == 3 else ENTRY+8), "incorrect return boundary")
    check(m.reg_read(UC_ARM64_REG_TPIDR_EL0) == pointer and
          m.reg_read(UC_ARM64_REG_TPIDRRO_EL0) == (A if pointer == B else B),
          "unexpected system-register mutation")
    return {"budget":budget, "tpidr_el0":hex(pointer), "tpidrro_el0":hex(A if pointer == B else B),
            "result_x0":expect, "pc":hex(pc), "returned":pc == RETURN,
            "trace_pc_x0_before":[[hex(a),hex(b)] for a,b in pc_trace],
            "memory_reads":[[hex(a),n] for a,n in reads]}


def oracle(code, blobs):
    from unicorn.arm64_const import UC_ARM64_REG_TPIDR_EL0
    records = {v:blobs[f"tls{v}.bin"] for v in (42,99)}
    traces = []
    for layout in ((42,99),(99,42)):
        # Both instances remain live at once with their own architectural
        # register values, despite identical code and guest address layouts.
        left = new_context(code,layout,records,A)
        right = new_context(code,layout,records,B)
        traces.extend((execute(left,A,layout[0],3),execute(right,B,layout[1],3)))
        check((left.reg_read(UC_ARM64_REG_TPIDR_EL0),right.reg_read(UC_ARM64_REG_TPIDR_EL0)) == (A,B),
              "setting/running a second VM changed the first VM's thread pointer")
        for idx, pointer in enumerate((A,B)):
            traces.append(execute(new_context(code,layout,records,pointer),pointer,layout[idx],2))
    return traces


def main():
    a = argparse.ArgumentParser(description=__doc__)
    a.add_argument("--rebuild",action="store_true")
    a.add_argument("--unicorn",action="store_true")
    a.add_argument("--json",action="store_true")
    args = a.parse_args()
    if args.json and not args.unicorn:
        a.error("--json requires --unicorn")
    blobs = {f:(ROOT/f).read_bytes() for f in FILES}
    code = inspect(blobs)
    if args.rebuild:
        with tempfile.TemporaryDirectory(prefix="owned-arm-tls-repro-") as t:
            for i in (1,2):
                dest = Path(t)/str(i)
                build(dest)
                check(all((dest/f).read_bytes()==blobs[f] for f in FILES), "nonreproducible output")
        view = subprocess.check_output(["llvm-objdump","-d",str(ROOT/FILES[0])],text=True)
        check("TPIDR_EL0" in view and "d53bd040" in view, "LLVM disassembly does not match architectural MRS")
    traces = oracle(code,blobs) if args.unicorn else []
    if args.json:
        import unicorn
        print(json.dumps({"unicorn":unicorn.__version__,"traces":traces},indent=2))
    else:
        print("PASS: static ELF with one RX PT_LOAD and no PT_TLS, exact MRS/LDR/RET"
              + (", identical clean rebuilds" if args.rebuild else "")
              + (", four full Unicorn calls + four one-short controls; architectural per-instance TLS" if traces else ""))


if __name__ == "__main__":
    main()
