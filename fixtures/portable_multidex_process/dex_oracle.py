"""Bounded independent DEX metadata reader for the three pinned owned 7Q APKs."""
from dataclasses import dataclass
import hashlib
import io
from pathlib import Path
import struct
from zipfile import ZIP_STORED, ZipFile

HERE = Path(__file__).resolve().parent
FIX = HERE.parent / "portable_multidex"
PREFIX = "Lcom/example/fieldmultidex/"
ACTIVITY = PREFIX + "ReportScreen;"
OBJECT = "Ljava/lang/Object;"
DEX_NAMES = ("classes.dex", "classes2.dex")


def need(ok, why):
    if not ok:
        raise AssertionError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def unpack(raw, offset, code):
    fmt = "<" + code
    need(0 <= offset <= len(raw) - struct.calcsize(fmt), "DEX/header read out of bounds")
    return struct.unpack_from(fmt, raw, offset)


def leb(data, pos):
    n = 0
    for shift in range(0, 35, 7):
        need(0 <= pos < len(data), "DEX LEB read out of bounds")
        b = data[pos]
        pos += 1
        n |= (b & 127) << shift
        if not b & 128:
            need(n < 2**32, "DEX LEB overflow")
            return n, pos
    raise AssertionError("nonterminating DEX LEB")


def checked(path, expected, cap=65536):
    need(path.resolve(strict=True) == path and path.is_file(), f"expected fixed local input: {path.name}")
    with path.open("rb") as src:
        raw = src.read(cap + 1)
    need(0 < len(raw) <= cap and sha(raw) == expected, f"fixture pin differs: {path.name}")
    return raw


@dataclass(frozen=True)
class Method:
    owner: str
    name: str
    args: tuple
    result: str

    @property
    def tag(self):
        need(self.result in ("I", "V"), "unmodeled return type")
        return f"{self.owner}::{self.name}/{len(self.args)}->{'int' if self.result == 'I' else 'void'}"

    @property
    def descriptor(self):
        return f"{self.owner}->{self.name}({''.join(self.args)}){self.result}"


class Dex:
    def __init__(self, data):
        self.data = data
        need(data[:8] == b"dex\n035\0" and unpack(data, 32, "I")[0] == len(data),
             "expected D8 DEX 035")
        strings = []
        for off, in self.table(56,"I"):
            size, start = leb(data, off)
            end = data.index(0,start)
            t = data[start:end].decode("ascii")
            need(len(t) == size, "unexpected non-ASCII fixture string")
            strings.append(t)
        self.types = [strings[idx] for idx, in self.table(64,"I")]
        protos = []
        for _, result, args_off in self.table(72,"III"):
            args = ()
            if args_off:
                count, = unpack(data,args_off,"I")
                need(count <= 8, "fixture method argument cap")
                args = tuple(self.types[ix] for ix in unpack(data,args_off+4,f"{count}H"))
            protos.append((args,self.types[result]))
        self.methods = [Method(self.types[c],strings[n],*protos[p]) for c,p,n in self.table(88,"HHI")]
        self.fields = [
            f"{self.types[c]}->{strings[n]}:{self.types[t]}" for c,t,n in self.table(80,"HHI")
        ]
        self.definitions = {}
        self.field_defs = {}
        self.method_defs = {}
        for index,(cls,flags,super_id,interfaces,_,_,code,static_init) in enumerate(self.table(96,"8I")):
            need(not interfaces and not static_init and super_id < len(self.types),
                 "unexpected fixture class structure")
            owner = self.types[cls]
            need(owner not in self.definitions, "duplicate inside a DEX")
            self.definitions[owner] = {"class_def_idx":index,"class_idx":cls,"base_class":self.types[super_id]}
            sizes = []
            for _ in range(4):
                size,code = leb(data,code)
                sizes.append(size)
            need(sizes[0]==0 and sum(sizes)<=32,"unexpected static fields or member count")
            for n, limit in enumerate(sizes):
                idx = 0
                for _ in range(limit):
                    delta,code = leb(data,code)
                    idx += delta
                    flags,code = leb(data,code)
                    if n < 2:
                        field = self.fields[idx]
                        need(field.startswith(owner+"->"),"instance field owner differs")
                        self.field_defs[field] = idx
                    else:
                        item,code = leb(data,code)
                        method = self.methods[idx]
                        regs,ins,outs,tries,_,length = unpack(data,item,"4H2I")
                        need(tries == 0 and 0 < length <= 128 and method.owner==owner,
                             "fixture code not in bounded portable profile")
                        self.method_defs[method.tag] = (idx,unpack(data,item+16,f"{length}H"))
        need(1 <= len(self.definitions) <= 6, "unexpected owning classes")

    def table(self, at, fmt):
        count, start = unpack(self.data,at,"II")
        need(count <= 512,"oversize fixed-fixture ID table")
        width = struct.calcsize("<"+fmt)
        return [unpack(self.data,start+i*width,fmt) for i in range(count)]

    def sites(self, caller):
        _,words = self.method_defs[caller]
        cursor=0
        output={}
        while cursor < len(words):
            word=words[cursor]
            op=word & 255
            size=width(op)
            need(cursor+size<=len(words),"instruction overran its code item")
            if 0x6e <= op <= 0x72:
                idx=words[cursor+1]
                output[cursor]={"kind":("virtual","virtual","constructor","static","interface")[op-0x6e],
                                "opcode":f"0x{op:02x}","local_method_id":idx,
                                "declared":self.methods[idx].tag}
            if 0x52 <= op <= 0x5f:
                idx=words[cursor+1]
                output[cursor]={"kind":"field","opcode":f"0x{op:02x}",
                                "local_field_id":idx,"declared":self.fields[idx]}
            cursor+=size
        need(cursor == len(words),"code did not end at exact boundary")
        return output


def width(op):
    groups={
        1:(set(range(0x0a,0x13)) | set(range(0x7b,0x90)) | set(range(0xb0,0xd0)) |
           {0x00,0x01,0x04,0x07,0x1d,0x1e,0x21,0x27,0x28}),
        2:(set(range(0x32,0x3e)) | set(range(0x44,0x6e)) | set(range(0x90,0xb0)) |
           set(range(0xd0,0xe3)) | {0x02,0x05,0x08,0x13,0x15,0x16,0x19,0x1a,0x1c,0x1f,0x20,0x22,0x23,0x29}),
        3:(set(range(0x6e,0x73)) | set(range(0x74,0x79)) | {0x03,0x06,0x09,0x14,0x17,0x1b,0x24,0x25,0x26,0x2a,0x2b,0x2c}),
        5:{0x18},
    }
    for size,ops in groups.items():
        if op in ops: return size
    raise AssertionError(f"unexpected fixture opcode 0x{op:02x}")


class Package:
    def __init__(self,raw):
        self.raw=raw
        self.units={}
        self.dex_sha={}
        self.dex_base={}
        self.parents={}
        self.owner={}
        self.collisions={}
        with ZipFile(io.BytesIO(raw)) as z:
            names=[n for n in z.namelist() if n.endswith(".dex")]
            need(tuple(names)==DEX_NAMES,"expected exactly two canonical DEX ZIP entries")
            m=z.getinfo("AndroidManifest.xml")
            need(0<m.file_size<=16384,"unexpected binary manifest size")
            self.manifest=z.read(m)
            for ordinal,n in enumerate(DEX_NAMES,1):
                member=z.getinfo(n)
                need(0<member.file_size<=65536 and member.compress_type==ZIP_STORED,"unexpected DEX member layout")
                blob=z.read(member)
                ident,namelen,extra=unpack(raw,member.header_offset,"I22xHH")
                base=member.header_offset+30+namelen+extra
                need(ident==0x04034b50 and raw[base:base+len(blob)]==blob,"DEX entry offset not exact")
                self.dex_base[ordinal]=base
                self.dex_sha[ordinal]=sha(blob)
                part=Dex(blob)
                self.units[ordinal]=part
                for owner,meta in part.definitions.items():
                    if owner in self.owner:
                        self.collisions[owner]=[self.owner[owner],ordinal]
                    else:
                        self.owner[owner]=ordinal
                        self.parents[owner]=meta["base_class"]

    def declared_site(self,caller,pc):
        owner=caller.split("::",1)[0]
        u=self.owner[owner]
        return u,self.units[u].sites(caller)[pc]

    def method_location(self,tag):
        cls=tag.split("::",1)[0]
        u=self.owner.get(cls)
        if u:
            return {"unit":u,"local_method_id":self.units[u].method_defs[tag][0]}
        need(cls in (OBJECT,"Landroid/app/Activity;"),"unexpected external method in portable lifecycle")
        return None
