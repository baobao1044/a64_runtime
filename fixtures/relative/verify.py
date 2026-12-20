"""Independent metadata-only oracle for the checked-in, owned librelative.so fixture."""
import argparse
import hashlib
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
sys.dont_write_bytecode = True
from build import HERE, build

DIGEST = "205ae4d0991fe61301a085d6a5d5a1e82b680fafbb53296fee6eea218e2040de"
READELF = ["llvm-readelf", "-W", "-h", "-l", "-d", "-r", "-s", "-S"]
CASES = [(0x40000000, 0x40020228, 0x40000218),
         (0x40100000, 0x40120228, 0x40100218)]


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def verify(b):
    unpack = lambda spec, off: struct.unpack_from("<" + spec, b, off)
    u64 = lambda off: unpack("Q", off)[0]
    require(len(b) == 1968 and hashlib.sha256(b).hexdigest() == DIGEST, "fixture digest/length")
    require(b[:7] == bytes.fromhex("7f454c46020101") and unpack("HHI",16)==(3,183,1)
            and u64(24)==0, "ELF64 little-endian AArch64 shared object, no entry")
    phoff, shoff = unpack("QQ",32)
    phsize, phnum, shsize, shnum, shstr = unpack("5H",54)
    ph = [unpack("IIQQQQQQ", phoff+i*phsize) for i in range(phnum)]
    require([p[0] for p in ph] == [6,1,1,1,2,0x6474e551], "unexpected segment types/TLS")
    require(ph[-1][1] == 6 and ph[-1][5:7] == (0,0), "non-executable stack")
    loads = [p for p in ph if p[0] == 1]

    def file_range(va, size):
        matches = [p for p in loads if p[3] <= va and va+size <= p[3]+p[5]]
        require(len(matches) == 1, "file range must be in one PT_LOAD")
        return matches[0], matches[0][2]+va-matches[0][3]

    sh = [unpack("IIQQQQIIQQ", shoff+i*shsize) for i in range(shnum)]
    def names_at(strings,idx):
        start = strings[4] + idx
        end = b.index(0,start,strings[4]+strings[5])
        return b[start:end].decode("ascii")
    sec = {names_at(sh[shstr],s[0]): s for s in sh}
    require(not any(s[2] & 0x400 for s in sh), "unexpected SHF_TLS")
    syms = {}
    for name in (".symtab",".dynsym"):
        s=sec[name]
        table=[]
        for off in range(s[4],s[4]+s[5],s[9]):
            idx,info,other,section,value,size=unpack("IBBHQQ",off)
            table.append((names_at(sh[s[6]],idx),info,section,value,size))
        syms[name]=table
    dyn = syms[".dynsym"]
    require(len(dyn)==2 and dyn[0]==("",0,0,0,0) and dyn[1][0:2]==("guest_pointer_slot",17)
            and dyn[1][2]!=0, "unexpected dynamic imports or exports")
    marker = next(x for x in syms[".symtab"] if x[0]=="marker")
    require(marker[1]==1 and marker[4]==8, "marker is local object")
    p=next(x for x in ph if x[0]==2)
    entries=[unpack("QQ",i) for i in range(p[2],p[2]+p[5],16)]
    tags=dict(entries)
    require(len(tags)==len(entries) and entries[-1]==(0,0) and
            set(tags)=={0,4,5,6,7,8,9,10,11,14,0x6ffffff9},
            "unexpected/duplicate tags (dependencies, init, PLT or other relocation mechanism)")
    require((tags[7],tags[8],tags[9],tags[0x6ffffff9])==(0x200,24,24,1), "RELA tags")
    r=sec[".rela.dyn"]
    require((r[1],r[2],r[3],r[5],r[9])==(4,2,tags[7],tags[8],tags[9]), "SHT_RELA/DT_RELA")
    rp,roff=file_range(tags[7],24)
    require(rp[1]==4 and roff==r[4], "RELA table not in readonly LOAD")
    slot,info,addend=unpack("QQq",roff)
    require(info==1027 and slot==dyn[1][3] and addend==marker[3], "RELA disagrees with symbol values")
    sp,soff=file_range(slot,8)
    mp,moff=file_range(addend,8)
    require((sp[1],soff,u64(soff))==(6,0x228,0), "wrong flags/offset/initial value for pointer slot")
    require((mp[1],b[moff:moff+8])==(4,b"RelaMark"), "wrong marker/flags for pointee")
    print("ELF static SHA256:", DIGEST)
    for bias,slot_expected,word_expected in CASES:
        require(all(bias % l[7] == 0 for l in loads), "bias violates alignment")
        # Oracle path 1: RELA formula for relocation P and value B+A.
        # Path 2: independent, static symbol addresses; compare to hand-calculated constants.
        require(bias + slot == bias + dyn[1][3] == slot_expected and
                bias + addend == bias + marker[3] == word_expected, "bad expected address")
        print(f"bias={bias:#x} slot={slot_expected:#x} expected_word={word_expected:#x}"
              f" little_endian={word_expected.to_bytes(8,'little').hex(' ')}")
    print("No guest code executed; only metadata and oracle arithmetic were checked.")


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--rebuild",action="store_true",help="compare two builds and stored llvm-readelf report")
    args=p.parse_args()
    artifact=HERE/"librelative.so"
    checked=artifact.read_bytes()
    verify(checked)
    if args.rebuild:
        for _ in range(2):
            with tempfile.TemporaryDirectory() as td:
                out=Path(td)/artifact.name
                build(out)
                require(out.read_bytes()==checked, "scratch build is not byte-identical")
        dump=subprocess.check_output(READELF+[artifact],text=True)
        require(dump.splitlines()==(HERE/"llvm-readelf.txt").read_text(encoding="utf-8").splitlines(),
                "readelf snapshot differs")
        print("Two scratch rebuilds byte-identical to fixture; llvm-readelf snapshot verified.")
