"""Rebuild DEX 035, binary AXML and an unsigned ZIP_STORED APK (stdlib only)."""
import hashlib
from io import BytesIO
from pathlib import Path
import struct
import zipfile
import zlib

ROOT = Path(__file__).resolve().parent
LIB = ROOT.parent / "jni" / "libnativefixture.so"
LIB_ENTRY = "lib/arm64-v8a/libnativefixture.so"
PKG = "com.example.nativefixture"
SMOKE = "Lcom/example/nativefixture/Smoke;"
OBJECT = "Ljava/lang/Object;"
NO = 0xffffffff

def p(fmt, *values): return struct.pack("<"+fmt, *values)
def put(data, off, fmt, *values): struct.pack_into("<"+fmt, data, off, *values)
def align(data): data.extend(b"\0" * (-len(data) % 4))
def uleb(n):
    out = bytearray()
    while n >= 128:
        out.append(128 | (n & 127))
        n >>= 7
    out.append(n)
    return out

def manifest():
    # No framework attributes, namespaces, launcher or permission required.
    names = ["manifest", "package", PKG, "application"]
    data, offsets = bytearray(), []
    for s in names:
        raw = s.encode("ascii")
        offsets.append(len(data))
        data.extend(bytes([len(raw),len(raw)]) + raw + b"\0")
    align(data)
    def chunk(k, hs, body): return p("HHI", k, hs, 8+len(body)) + body
    pool = chunk(1,28,p("5I",len(names),0,256,28+4*len(names),0)
                 +p("4I",*offsets)+data)
    def start(line,name,*attrs):
        return chunk(0x102,16,p("IIII6H",line,NO,NO,names.index(name),20,20,len(attrs),0,0,0)
                     +b"".join(attrs))
    def end(line,name): return chunk(0x103,16,p("4I",line,NO,NO,names.index(name)))
    attr = p("IIIHBBI",NO,names.index("package"),names.index(PKG),8,0,3,names.index(PKG))
    return chunk(3,8,pool+start(1,"manifest",attr)+start(2,"application")+
                 end(2,"application")+end(3,"manifest"))

def dex():
    strings = sorted({"I","II",SMOKE,OBJECT,"answer","nativeAnswer"})
    types = sorted(["I",SMOKE,OBJECT],key=strings.index)
    s,t = strings.index,types.index
    # Proto indices are ordered by return type, then the argument type list.
    # Both method_ids share a class and sort by name, then proto.
    os = 112
    ot = os+4*len(strings)
    op = ot+4*len(types)
    om = op+24
    oc = om+16
    od = oc+32
    b = bytearray(od)
    for i, string in enumerate(strings):
        put(b,os+i*4,"I",len(b))
        raw = string.encode("ascii")
        b.extend(uleb(len(raw))+raw+b"\0")
    for i, desc in enumerate(types): put(b,ot+4*i,"I",s(desc))
    align(b)
    params = len(b)
    b.extend(p("IH",1,t("I"))); align(b)
    put(b,op,"III",s("I"),t("I"),0)             # ()I
    put(b,op+12,"III",s("II"),t("I"),params)   # (I)I
    put(b,om,"HHI",t(SMOKE),0,s("answer"))
    put(b,om+8,"HHI",t(SMOKE),1,s("nativeAnswer"))
    codeoff = len(b)
    insns = (0x0013,37,0x1071,1,0x0000,0x000a,0x000f)
    b.extend(p("4H2I",1,0,1,0,0,len(insns))+p("7H",*insns))
    cd = len(b)
    b.extend(bytes((0,0,2,0)))
    b.extend(uleb(0)+uleb(0x9)+uleb(codeoff))  # public static answer
    b.extend(uleb(1)+uleb(0x109)+uleb(0))      # public static native, no bytecode
    put(b,oc,"8I",t(SMOKE),1,t(OBJECT),0,NO,0,cd,0)
    align(b)
    maps = len(b)
    items = [(0,1,0),(1,len(strings),os),(2,len(types),ot),(3,2,op),(5,2,om),
             (6,1,oc),(0x2002,len(strings),od),(0x1001,1,params),
             (0x2001,1,codeoff),(0x2000,1,cd),(0x1000,1,maps)]
    b.extend(p("I",len(items)))
    for kind,count,off in items: b.extend(p("HHII",kind,0,count,off))
    b[:8] = b"dex\n035\0"
    put(b,32,"20I",len(b),112,0x12345678,0,0,maps,len(strings),os,len(types),ot,
        2,op,0,0,2,om,1,oc,len(b)-od,od)
    b[12:32] = hashlib.sha1(b[32:]).digest()
    put(b,8,"I",zlib.adler32(b[12:]) & NO)
    return bytes(b)

def build():
    buf = BytesIO()
    with zipfile.ZipFile(buf,"w") as apk:
        for name,raw in [("AndroidManifest.xml",manifest()),("classes.dex",dex()),
                         (LIB_ENTRY,LIB.read_bytes())]:
            member = zipfile.ZipInfo(name,(1980,1,1,0,0,0))
            member.create_system = 3
            member.external_attr = 0o100644 << 16
            member.compress_type = zipfile.ZIP_STORED
            apk.writestr(member,raw)
    return buf.getvalue()

if __name__ == "__main__":
    for name, raw in [("classes.dex",dex()),("jni-smoke.apk",build())]:
        (ROOT/name).write_bytes(raw)
        print(name,len(raw),"bytes",hashlib.sha256(raw).hexdigest())
