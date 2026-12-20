"""Verify a first-party JNI GetVersion call. No Android image, network, or SDK."""
import argparse
import hashlib
from pathlib import Path
import re
import shutil
import struct
import subprocess
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
NAME = "libjnienv.so"
SYMBOL = "guest_get_jni_version"
SHA256 = "a89d01db8b31b82174600e274ccdc9503d9299b3c6b5c8f24ef7ca5fae095313"
WORDS = (0xd10043ff, 0xf90003fe, 0xf9400009, 0xf940112a, 0xd63f0140, 0xf94003fe, 0x910043ff, 0xd65f03c0)
NATIVE_VERSION = 0x00010006

def check(ok, reason):
    if not ok:
        raise RuntimeError(reason)

def tool(name):
    path = shutil.which(name) or shutil.which(name + ".exe")
    check(path, f"missing required tool: {name}")
    return path

def rebuild(d):
    obj, so = d / "version.o", d / NAME
    subprocess.run([tool("llvm-mc"), "-triple=aarch64-linux-android", "-filetype=obj",
                    str(HERE / "version.S"), "-o", str(obj)], check=True)
    subprocess.run([tool("ld.lld"), "-m", "aarch64linux", "-shared", "--build-id=none",
                    "--hash-style=sysv", "-z", "noexecstack", "-soname", NAME,
                    str(obj), "-o", str(so)], check=True)
    return so.read_bytes()

def inspect_image(so):
    data = so.read_bytes()
    check(hashlib.sha256(data).hexdigest() == SHA256, "unexpected artifact digest")
    check(data[:7] == b"\x7fELF\x02\x01\x01" and struct.unpack_from("<HH",data,16)==(3,183),
          "expected little-endian AArch64 ET_DYN")
    listing = subprocess.check_output([tool("llvm-readelf"), "--wide", "--dyn-syms", "-d", "-r", str(so)], text=True)
    tags = re.findall(r"^\s*0x[0-9a-f]+\s+\((\w+)\)", listing, re.M)
    check(sorted(tags)==sorted(["SONAME","SYMTAB","SYMENT","STRTAB","STRSZ","HASH","NULL"]),
          "unexpected dynamic tags (including relocations, constructors or dependencies)")
    check(f"Library soname: [{NAME}]" in listing and "There are no relocations" in listing, "incorrect SONAME or relocations found")
    symbols=re.findall(r"^\s*(\d+):\s+([0-9a-fA-F]+)\s+(\d+)\s+(\w+)\s+(\w+)\s+(\w+)\s+(\w+)([^\r\n]*)",listing,re.M)
    check(len(symbols)==2 and symbols[0][6]=="UND" and symbols[0][7].strip()=="", "expected exactly one defined dynamic symbol")
    n,va,size,typ,bind,vis,index,name=symbols[1]
    check((size,typ,bind,vis,name.strip())==("32","FUNC","GLOBAL","DEFAULT",SYMBOL) and index.isdigit(), "unexpected export")
    value=int(va,16)
    ph=struct.unpack_from("<Q",data,32)[0]
    entsize,count=struct.unpack_from("<HH",data,54)
    segments=[]
    for i in range(count):
        typ,fl,off,v,_,fs,ms,_=struct.unpack_from("<IIQQQQQQ",data,ph+entsize*i)
        if typ==1:
            check(fs<=ms and off+fs<=len(data), "bad PT_LOAD bounds")
            segments.append((fl,off,v,fs,ms))
    offsets=[off+value-v for fl,off,v,fs,_ in segments if fl==5 and v<=value and value+32<=v+fs]
    check(len(offsets)==1 and struct.unpack_from("<8I",data,offsets[0])==WORDS, "export not file-backed RX or opcode mismatch")
    return data,segments,value

def oracle(data,segments,entry,bias,env,table,callback,stop,version,budget):
    from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
    from unicorn import UC_PROT_READ as R, UC_PROT_WRITE as W, UC_PROT_EXEC as X
    from unicorn.arm64_const import (UC_ARM64_REG_X0 as X0, UC_ARM64_REG_W0 as W0, UC_ARM64_REG_X11 as X11,
                                     UC_ARM64_REG_X30 as LR, UC_ARM64_REG_SP as SP, UC_ARM64_REG_PC as PC)
    mu=Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    for fl,off,v,fs,ms in segments:
        start=(bias+v)&~4095
        end=(bias+v+ms+4095)&~4095
        mu.mem_map(start,end-start)
        mu.mem_write(bias+v,data[off:off+fs])
        mu.mem_protect(start,end-start,(R if fl&4 else 0)|(W if fl&2 else 0)|(X if fl&1 else 0))
    for ptr,cell in ((env,struct.pack("<Q",table)), (table,b"\x00"*32+struct.pack("<Q",callback))):
        mu.mem_map(ptr&~4095,4096,R|W)
        mu.mem_write(ptr,cell)
        mu.mem_protect(ptr&~4095,4096,R)
    # These are synthetic addresses; zero is not an instruction we wish to execute.
    # Redirection stops/resumes Unicorn. No native host function address is exposed.
    for p in (callback,stop):
        mu.mem_map(p&~4095,4096,R|X)
    initial_sp=0x03001000
    mu.mem_map(initial_sp-4096,4096,R|W)
    mu.reg_write(SP,initial_sp)
    mu.reg_write(X11,0x33)
    mu.reg_write(X0, env)
    mu.reg_write(LR, stop)
    seen=[]; events=[]; accesses=[]
    start=bias+entry
    def on_code(u,p,size,_):
        if p == callback:
            check(u.reg_read(X0)==env and u.reg_read(LR)==start+20 and u.reg_read(SP)==initial_sp-16 and u.mem_read(initial_sp-16,8)==struct.pack("<Q",stop), "callback ABI state incorrect")
            events.append(p)
            u.reg_write(X11,0x0badc0de)  # a callback is allowed to clobber caller-saved registers
            u.reg_write(W0,version)
            u.reg_write(PC,u.reg_read(LR))
            # Stop now so no synthetic callback instruction can execute.
            u.emu_stop()
        elif len(seen)==budget:
            u.emu_stop()
        else:
            check(p==start+4*len(seen) and size==4, "wrong guest instruction sequence")
            seen.append(p)
    mu.hook_add(UC_HOOK_CODE,on_code)
    mu.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,lambda u,kind,a,s,v,ctx: accesses.append((kind,a,s)))
    mu.emu_start(start,stop,count=16)
    if len(events)==1 and mu.reg_read(PC)==start+20:
        mu.emu_start(start+20,stop,count=8)
    from unicorn import UC_MEM_READ, UC_MEM_WRITE
    check(len(seen)==budget and events==[callback], "wrong number of guest steps or callbacks")
    check(accesses==[(UC_MEM_WRITE,initial_sp-16,8),(UC_MEM_READ,env,8),(UC_MEM_READ,table+32,8),(UC_MEM_READ,initial_sp-16,8)], "stack/JNIEnv/vtable accesses differ")
    check(mu.reg_read(SP)==initial_sp and mu.reg_read(LR)==stop and mu.reg_read(X11)==0x0badc0de, "stack, LR, or clobber check failed")
    check(mu.reg_read(X0)==version and mu.reg_read(PC)==(stop if budget==8 else start+28), "incorrect return or PC")
    return len(seen),len(events)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--rebuild",action="store_true",help="build twice in temporary directories and compare bytes")
    p.add_argument("--unicorn",action="store_true",help="verify guest ELF machine code and callback independently")
    a=p.parse_args()
    data,segs,v=inspect_image(HERE/NAME)
    print(f"PASS: {len(data)} bytes; {SHA256}; {SYMBOL} ELF VA {v:#x}, 32 bytes")
    if a.rebuild:
        with TemporaryDirectory() as d1, TemporaryDirectory() as d2:
            check(rebuild(Path(d1))==rebuild(Path(d2))==data,"scratch builds do not match the shipped artifact")
        print("PASS: two fresh scratch builds match shipped artifact byte-for-byte.")
    if a.unicorn:
        # Different image biases, offsets, table addresses, call targets, LR sentinels;
        # sentinel value is a control to rule out a hardcoded guest return literal.
        layouts=[(0x400000,0x1400018,0x1500028,0x1600040,0x1700050),
                 (0x900000,0x2700070,0x2600010,0x2500080,0x2400004)]
        for layout in layouts:
            for version in (NATIVE_VERSION,0x10203004):
                for budget in (7,8):
                    oracle(data,segs,v,*layout,version,budget)
        print("PASS: 8 Unicorn cases; 2 independently located images and JNI tables, 2 callback results, budgets 7/8.")
        print("JNI 1.6: W0=0x00010006 (65542), 8 guest instructions, 3 guest reads + 1 guest write, 1 host callback; returns to caller.")
        print("Budget 7: callback completes; SP and LR restored, at RET before guest return. Distinct callback value reaches W0 unchanged.")
if __name__=="__main__":
    main()
