"""Reproduce an unsigned APK containing a minimal Activity and binary AndroidManifest.xml.
Python 3, stdlib only. No Android system image or Google code/data is embedded.
"""
import argparse
import hashlib
from pathlib import Path
import struct
import zipfile
import zlib

ROOT = Path(__file__).resolve().parent
NO = 0xffffffff
URI = "http://schemas.android.com/apk/res/android"
PKG = "com.example.textview"
MAIN = "android.intent.action.MAIN"
LAUNCHER = "android.intent.category.LAUNCHER"

def p(fmt, *v): return struct.pack("<"+fmt, *v)
def put(b, at, fmt, *v): struct.pack_into("<"+fmt, b, at, *v)
def align(b): b.extend(bytes(-len(b) % 4))
def uleb(n):
    b = bytearray()
    while n >= 128:
        b.append(128 | (n & 127))
        n >>= 7
    return bytes(b) + bytes([n])

def chunk(k, hs, body):
    return p("HHI", k, hs, 8+len(body)) + body

def manifest():
    names = ["name","exported","minSdkVersion","targetSdkVersion","android",URI,
             "manifest","package",PKG,"uses-sdk","application","activity",
             ".MainActivity","intent-filter","action",MAIN,"category",LAUNCHER]
    ids, offsets, payload = {n:i for i,n in enumerate(names)}, [], bytearray()
    for s in names:
        raw = s.encode("ascii")
        assert len(raw) < 128
        offsets.append(len(payload))
        payload += bytes([len(raw), len(raw)]) + raw + b"\0"
    align(payload)
    sp = chunk(1, 28, p("5I",len(names),0,0x100,28+4*len(names),0)
               + p(f"{len(names)}I",*offsets) + payload)
    rm = chunk(0x180, 8, p("4I",0x01010003,0x01010010,0x0101020c,0x01010270))
    def node(k, line, body):
        return chunk(k,16,p("II",line,NO)+body)
    def start(line,name,*attrs):
        return node(0x102,line,p("II6H",NO,ids[name],20,20,len(attrs),0,0,0)+b"".join(attrs))
    def end(line,name):
        return node(0x103,line,p("2I",NO,ids[name]))
    def a(ns,name,value,typ):
        raw = ids[value] if typ == 3 else NO
        return p("IIIHBBI",NO if ns is None else ids[ns],ids[name],raw,8,0,typ,
                 raw if typ == 3 else value)
    ns = p("II",ids["android"],ids[URI])
    body = b"".join([sp,rm,node(0x100,1,ns),start(1,"manifest",a(None,"package",PKG,3)),
        start(2,"uses-sdk",a(URI,"minSdkVersion",21,0x10),a(URI,"targetSdkVersion",28,0x10)),end(2,"uses-sdk"),
        start(3,"application"),start(4,"activity",a(URI,"name",".MainActivity",3),
        a(URI,"exported",NO,0x12)),start(5,"intent-filter"),start(6,"action",a(URI,"name",MAIN,3)),
        end(6,"action"),start(7,"category",a(URI,"name",LAUNCHER,3)),end(7,"category"),
        end(8,"intent-filter"),end(9,"activity"),end(10,"application"),end(11,"manifest"),node(0x101,11,ns)])
    return chunk(3,8,body)

def dex():
    activity = "Landroid/app/Activity;"
    bundle = "Landroid/os/Bundle;"
    context = "Landroid/content/Context;"
    view = "Landroid/view/View;"
    text = "Landroid/widget/TextView;"
    chars = "Ljava/lang/CharSequence;"
    main = "Lcom/example/textview/MainActivity;"
    label = "Hello from APK"
    types = sorted((activity, bundle, context, view, text, chars, main, "V"))
    strings = sorted(set(types) | {"<init>", "onCreate", "setContentView", "setText", label, "VL"})
    t, s = types.index, strings.index
    # All prototypes return void; order the arguments by their type indices.
    protos = sorted([(), (bundle,), (context,), (view,), (chars,)], key=lambda a:tuple(map(t,a)))
    methods = sorted([(activity, "<init>", ()), (activity, "onCreate", (bundle,)),
                      (activity, "setContentView", (view,)), (text, "<init>", (context,)),
                      (text, "setText", (chars,)), (main, "<init>", ()),
                      (main, "onCreate", (bundle,))],
                     key=lambda m:(t(m[0]), s(m[1]), protos.index(m[2])))
    def mid(c, n, *a): return methods.index((c,n,a))
    os = 112
    ot = os+4*len(strings)
    op = ot+4*len(types)
    om = op+12*len(protos)
    oc = om+8*len(methods)
    od = oc+32
    b = bytearray(od)
    for i, st in enumerate(strings):
        put(b,os+4*i,"I",len(b))
        raw = st.encode("ascii")
        b.extend(uleb(len(raw))+raw+b"\0")
    for i, desc in enumerate(types): put(b,ot+4*i,"I",s(desc))
    align(b)
    params = len(b)
    for i, args in enumerate(protos):
        arg_offset = 0
        if args:
            align(b); arg_offset = len(b)
            b.extend(p("I",len(args))+p(f"{len(args)}H",*map(t,args)))
        put(b,op+12*i,"III",s("VL" if args else "V"),t("V"),arg_offset)
    for i,(klass,name,args) in enumerate(methods):
        put(b,om+8*i,"HHI",t(klass),protos.index(args),s(name))
    def code(regs, ins, outs, insns):
        align(b); at = len(b)
        b.extend(p("4H2I",regs,ins,outs,0,0,len(insns))+p(f"{len(insns)}H",*insns))
        return at
    ctor = code(1,1,1,(0x1070,mid(activity,"<init>"),0,0x000e))
    create = code(4,2,2,(
        0x206f,mid(activity,"onCreate",bundle),0x0032,
        0x0022,t(text),
        0x2070,mid(text,"<init>",context),0x0020,
        0x011a,s(label),
        0x206e,mid(text,"setText",chars),0x0010,
        0x206e,mid(activity,"setContentView",view),0x0002,
        0x000e))
    cd = len(b)
    b.extend(bytes((0,0,1,1)))
    for method,access,at in ((mid(main,"<init>"),0x10001,ctor),(mid(main,"onCreate",bundle),4,create)):
        b.extend(uleb(method)+uleb(access)+uleb(at))
    put(b,oc,"8I",t(main),1,t(activity),0,NO,0,cd,0)
    align(b)
    maps = len(b)
    items = [(0,1,0),(1,len(strings),os),(2,len(types),ot),(3,len(protos),op),
             (5,len(methods),om),(6,1,oc),(0x2002,len(strings),od),(0x1001,len(protos)-1,params),
             (0x2001,2,ctor),(0x2000,1,cd),(0x1000,1,maps)]
    b.extend(p("I",len(items)))
    for kind,count,off in items: b.extend(p("HHII",kind,0,count,off))
    b[:8] = b"dex\n035\0"
    put(b,32,"20I",len(b),112,0x12345678,0,0,maps,len(strings),os,
        len(types),ot,len(protos),op,0,0,len(methods),om,1,oc,len(b)-od,od)
    b[12:32] = hashlib.sha1(b[32:]).digest()
    put(b,8,"I",zlib.adler32(b[12:]) & NO)
    return bytes(b)

def build(path):
    with zipfile.ZipFile(path, "w") as apk:
        for name,raw in [("AndroidManifest.xml",manifest()),("classes.dex",dex())]:
            member = zipfile.ZipInfo(name,(1980,1,1,0,0,0))
            member.create_system, member.external_attr = 3, 0o100644 << 16
            member.compress_type = zipfile.ZIP_STORED
            apk.writestr(member,raw)

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--out",type=Path,default=ROOT/"textview.apk")
    path = ap.parse_args().out
    build(path)
    print("sha256",hashlib.sha256(path.read_bytes()).hexdigest(),path)

