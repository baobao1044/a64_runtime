"""Verify the actual Clang/LLD ELF TLS template and independently run both LE leaves."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile

from build import ROOT, FILES, build

DIGESTS = dict(zip(FILES, (
    "00ef25b4f223df507d9ca7b8e73587a4ff74f0aa18f4eeab084c7f0aa6d94ec3",
    "33768380526e74bb96ed0306468b02b7adb02cb77a43c6da6beec5d041c8b613",
    "4734ed604569f1255a6ea4d2037caa4ca79f2e0d7ce3d659ecd2ef92e884b699",
)))
ENTRY, BSS_ENTRY, STOP = 0x430000, 0x430014, 0x70000000
A, B = 0x1_5000_0040, 0x2_6000_0080
TCB_BYTES = 16


def check(ok, what):
    if not ok:
        raise ValueError(what)


def headers(b, kind):
    check(b[:7] == bytes.fromhex("7f454c46020101") and struct.unpack_from("<HHI",b,16)==(kind,183,1),
          "not the expected little-endian AArch64 ELF")
    start=struct.unpack_from("<Q",b,40)[0]
    size,n,stridx=struct.unpack_from("<HHH",b,58)
    check(size==64 and 0<stridx<n, "wrong section table")
    records=[struct.unpack_from("<IIQQQQIIQQ",b,start+i*size) for i in range(n)]
    tab=records[stridx]
    names=b[tab[4]:tab[4]+tab[5]]
    return {names[h[0]:names.index(0,h[0])].decode("ascii"):(idx,h) for idx,h in enumerate(records)},records


def symbols(b, table, sections):
    strings=sections[table[6]]
    s=b[strings[4]:strings[4]+strings[5]]
    check(table[9]==24, "wrong symbol table entry size")
    return [(s[name:s.index(0,name)].decode("ascii"), info, vis, ndx, value, size)
            for name,info,vis,ndx,value,size in struct.iter_unpack("<IBBHQQ",b[table[4]:table[4]+table[5]])]


def inspect_object(b):
    by_name,sections=headers(b,1)
    rela=by_name[".rela.text"][1]
    table=sections[rela[6]]
    sym=symbols(b,table,sections)
    actual=[]
    for where,info,addend in struct.iter_unpack("<QQq",b[rela[4]:rela[4]+rela[5]]):
        name,typ,_,_,_,_=sym[info>>32]
        check(typ==0x16 and addend==0, "object relocation not against the expected TLS symbol")
        actual.append((where,info & 0xffffffff,name))
    check(actual==[(4,549,"tls_initialized"),(8,551,"tls_initialized"),
                   (0x18,549,"tls_uninitialized"),(0x1c,551,"tls_uninitialized")],
          "not the expected compiler TPREL relocations")


def inspect_exec(b, initializer):
    by_name,sections=headers(b,2)
    check(set(by_name)=={"", ".text", ".tdata", ".tbss", ".symtab", ".strtab", ".shstrtab"},
          "unexpected linked sections, dynamic dependencies, or runtime relocations")
    phoff=struct.unpack_from("<Q",b,32)[0]
    phsize,phnum=struct.unpack_from("<HH",b,54)
    check((phoff,phsize,phnum)==(64,56,3) and struct.unpack_from("<Q",b,24)[0]==ENTRY,
          "wrong entry or program header table")
    rx,rw,tls=[struct.unpack_from("<IIQQQQQQ",b,phoff+i*phsize) for i in range(phnum)]
    check(rx==(1,5,0x1000,ENTRY,ENTRY,40,40,4096), "wrong RX program header")
    check(rw==(1,6,0x2000,0x440000,0x440000,4,20,4096), "wrong RW template backing")
    check(tls==(7,4,0x2000,0x440000,0x440000,4,20,32), "wrong PT_TLS extent")
    tidx,tdata=by_name[".tdata"]
    bidx,tbss=by_name[".tbss"]
    check((tdata[1],tdata[2],tdata[3],tdata[4],tdata[5],tdata[8])==(1,0x403,0x440000,0x2000,4,32)
          and (tbss[1],tbss[2],tbss[3],tbss[5],tbss[8])==(8,0x403,0x440010,4,16),
          "wrong TLS section flags/type/extent")
    table=by_name[".symtab"][1]
    sym={r[0]:r[1:] for r in symbols(b,table,sections)}
    check(sym["tls_initialized"]==(0x16,0,tidx,0,4) and
          sym["tls_uninitialized"]==(0x16,0,bidx,16,4), "wrong linked STT_TLS offsets")
    text_index=by_name[".text"][0]
    check(sym["read_tls_u32"]==(0x12,0,text_index,ENTRY,20) and
          sym["read_tls_zero"]==(0x12,0,text_index,BSS_ENTRY,20), "wrong reader symbols")

    _,_,offset,vaddr,_,filesz,memsz,align=tls
    prefix=TCB_BYTES+(vaddr-TCB_BYTES)%align
    check(prefix==32 and b[offset:offset+filesz]==struct.pack("<I",initializer),
          "wrong initial template or Variant 1 alignment")
    thread_block=bytearray(prefix+memsz)
    thread_block[prefix:prefix+filesz]=b[offset:offset+filesz]
    relative=(prefix+sym["tls_initialized"][-2],prefix+sym["tls_uninitialized"][-2])
    check(relative==(32,48) and thread_block[36:]==bytes(16), "wrong block offsets/BSS zeroing")
    code=b[rx[2]:rx[2]+rx[5]]
    wanted=[]
    for r in relative:
        wanted.extend((0xd53bd048,0x91400108,0x91000108 | r<<10,0xb9400100,0xd65f03c0))
    check(struct.unpack("<10I",code)==tuple(wanted),"LLVM LE patch does not match the ABI-derived offsets")
    return rx,rw,tls,bytes(thread_block),relative


def context(b, decode, tpidr):
    import unicorn as u
    from unicorn.arm64_const import UC_ARM64_REG_TPIDR_EL0, UC_ARM64_REG_TPIDRRO_EL0
    rx,rw,tls,thread,relative=decode
    m=u.Uc(u.UC_ARCH_ARM64,u.UC_MODE_ARM)
    for _,flags,off,va,_,filesz,memsz,align in (rx,rw):
        check(va%4096==0 and memsz<=4096,"unexpected PT_LOAD range")
        m.mem_map(va,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
        m.mem_write(va,b[off:off+filesz]+bytes(memsz-filesz))
        perm=u.UC_PROT_READ | (u.UC_PROT_EXEC if flags&1 else u.UC_PROT_WRITE)
        m.mem_protect(va,4096,perm)
    check(tpidr%tls[7]==0,"TP alignment")
    thread_page=tpidr & ~0xfff
    m.mem_map(thread_page,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    m.mem_write(tpidr,thread)
    m.reg_write(UC_ARM64_REG_TPIDR_EL0,tpidr)
    m.reg_write(UC_ARM64_REG_TPIDRRO_EL0,B if tpidr==A else A)
    return m


def leaf(m, entry, pointer, rel, expected, budget):
    import unicorn as u
    from unicorn.arm64_const import (UC_ARM64_REG_PC, UC_ARM64_REG_X0, UC_ARM64_REG_X8,
        UC_ARM64_REG_X30, UC_ARM64_REG_TPIDR_EL0)
    regs,reads=[],[]
    init=0x5432876500000000
    m.reg_write(UC_ARM64_REG_X0,init)
    m.reg_write(UC_ARM64_REG_X8,init+1)
    m.reg_write(UC_ARM64_REG_X30,STOP)
    def instruction(c,pc,_s,_d):
        regs.append((pc,c.reg_read(UC_ARM64_REG_X8),c.reg_read(UC_ARM64_REG_X0)))
    mh=m.hook_add(u.UC_HOOK_MEM_READ,lambda _m,_a,at,n,_v,_d:reads.append((at,n)))
    ch=m.hook_add(u.UC_HOOK_CODE,instruction)
    m.emu_start(entry,STOP,count=budget)
    m.hook_del(mh)
    m.hook_del(ch)
    end=m.reg_read(UC_ARM64_REG_PC)
    check(regs==[(entry,init+1,init),(entry+4,pointer,init),(entry+8,pointer,init),
                 (entry+12,pointer+rel,init),(entry+16,pointer+rel,expected)][:budget],
          "wrong TP, relocated offset, PC or W0 trace")
    check(end==(STOP if budget==5 else entry+16) and m.reg_read(UC_ARM64_REG_X0)==expected and
          m.reg_read(UC_ARM64_REG_TPIDR_EL0)==pointer and reads==[(pointer+rel,4)],
          "wrong exact completion, architectural thread pointer, or four-byte read")
    return {"entry":hex(entry),"tpidr_el0":hex(pointer),"read":[hex(pointer+rel),4],
            "x0":expected,"pc":hex(end),"budget":budget,"returned":end==STOP}


def oracle(blobs, parsed):
    trace=[]
    for i, initializer in enumerate((42,99)):
        b=blobs[f"tls{initializer}.elf"]
        shape=parsed[initializer]
        t1,t2=context(b,shape,A),context(b,shape,B)
        for pointer,m in ((A,t1),(B,t2)):
            rec=leaf(m,ENTRY,pointer,shape[4][0],initializer,5)
            trace.append(dict(elf=initializer,leaf="initialized",**rec))
            rec=leaf(m,ENTRY,pointer,shape[4][0],initializer,4)
            trace.append(dict(elf=initializer,leaf="initialized_one_short",**rec))
            rec=leaf(m,BSS_ENTRY,pointer,shape[4][1],0,5)
            trace.append(dict(elf=initializer,leaf="zero_fill",**rec))
            # Change one private .tbss copy and re-read without altering the
            # instructions or ELF file, proving the zero result is from TLS.
            if pointer==A:
                sentinel=17+i
                m.mem_write(pointer+shape[4][1],struct.pack("<I",sentinel))
                rec=leaf(m,BSS_ENTRY,pointer,shape[4][1],sentinel,5)
                trace.append(dict(elf=initializer,leaf="private_bss_changed",**rec))
        # B's zero-fill check after A was modified independently demonstrates
        # that neither thread's private TLS block aliases the other.
    return trace


def main():
    a=argparse.ArgumentParser(description=__doc__)
    a.add_argument("--rebuild",action="store_true")
    a.add_argument("--unicorn",action="store_true")
    a.add_argument("--json",action="store_true")
    args=a.parse_args()
    blobs={f:(ROOT/f).read_bytes() for f in FILES}
    check(all(hashlib.sha256(b).hexdigest()==DIGESTS[f] for f,b in blobs.items()),"digest mismatch")
    a42,a99=blobs["tls42.elf"],blobs["tls99.elf"]
    check(len(a42)==len(a99) and [i for i,(x,y) in enumerate(zip(a42,a99)) if x!=y]==[0x2000],
          "same-instructions controls must differ only by one template byte")
    inspect_object(blobs["tls42.o"])
    parsed={v:inspect_exec(blobs[f"tls{v}.elf"],v) for v in (42,99)}
    if args.rebuild:
        with tempfile.TemporaryDirectory(prefix="owned-pt-tls-repro-") as t:
            for i in (1,2):
                dest=Path(t)/str(i)
                build(dest)
                check(all((dest/f).read_bytes()==blobs[f] for f in FILES),"nonreproducible artifacts")
        o=subprocess.check_output(["llvm-readelf","-W","-r",str(ROOT/"tls42.o")],text=True)
        check(o.count("R_AARCH64_TLSLE_ADD_TPREL_HI12")==2 and
              o.count("R_AARCH64_TLSLE_ADD_TPREL_LO12_NC")==2,"LLVM object relocation mismatch")
    traces=oracle(blobs,parsed) if args.unicorn else []
    if args.json:
        print(json.dumps({"tcb_bytes":16,"padding":16,"tdata_tprel":32,"tbss_tprel":48,"traces":traces},indent=2))
    else:
        print("PASS: real C STT_TLS and paired TPREL relocations, ELF PT_TLS filesz=4 memsz=20 align=32,"
              " Variant 1 TP+32/TP+48"
              + (", two clean rebuilds identical" if args.rebuild else "")
              + (f", {len(traces)} independent Unicorn traces" if args.unicorn else ""))


if __name__=="__main__":
    main()
