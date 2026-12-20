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
PKG = "com.example.preferences"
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
    """Write a DEX 035: all class, method and prototype IDs use DEX ordering."""
    activity, ctx = "Landroid/app/Activity;", "Landroid/content/Context;"
    bundle, view, tv = "Landroid/os/Bundle;", "Landroid/view/View;", "Landroid/widget/TextView;"
    pref, editor = "Landroid/content/SharedPreferences;", "Landroid/content/SharedPreferences$Editor;"
    string, chars, integer = "Ljava/lang/String;", "Ljava/lang/CharSequence;", "Ljava/lang/Integer;"
    main = "Lcom/example/preferences/MainActivity;"
    # (declaring class, name, return type, parameter types)
    ct = (activity, "<init>", "V", ())
    oc = (activity, "onCreate", "V", (bundle,))
    gps = (activity, "getSharedPreferences", pref, (string,"I"))
    get = (pref,"getInt","I",(string,"I"))
    edit = (pref,"edit",editor,())
    puti = (editor,"putInt",editor,(string,"I"))
    commit = (editor,"commit","Z",())
    string_of = (integer,"toString",string,("I",))
    text_ctor = (tv,"<init>","V",(ctx,))
    set_text = (tv,"setText","V",(chars,))
    set_view = (activity,"setContentView","V",(view,))
    my_ct, my_oc = (main,"<init>","V",()), (main,"onCreate","V",(bundle,))
    rows = (ct,oc,gps,get,edit,puti,commit,string_of,text_ctor,set_text,set_view,my_ct,my_oc)
    types = sorted({x for c,_,r,args in rows for x in (c,r,*args)})
    ti = types.index
    def shorty(r,args): return "".join("L" if d[0] in "[L" else d for d in (r,*args))
    protos = sorted({(r,a) for _,_,r,a in rows},key=lambda pa:(ti(pa[0]),tuple(map(ti,pa[1]))))
    strings = sorted(set(types) | {n for _,n,_,_ in rows} | {shorty(*pa) for pa in protos}
                     | {"counter","launches"})
    si = strings.index
    methods = sorted(rows,key=lambda m:(ti(m[0]),si(m[1]),protos.index(m[2:])))
    mi = methods.index
    os = 112; ot = os+4*len(strings); op = ot+4*len(types)
    om = op+12*len(protos); oclass = om+8*len(methods); od = oclass+32
    b = bytearray(od)
    for i,st in enumerate(strings):
        put(b,os+4*i,"I",len(b)); b.extend(uleb(len(st))+st.encode("ascii")+b"\0")
    for i,desc in enumerate(types): put(b,ot+4*i,"I",si(desc))
    # Multiple prototypes may share argument lists but differ in return type.
    lists = {}
    for i,(r,args) in enumerate(protos):
        if args and args not in lists:
            align(b); lists[args] = len(b)
            b.extend(p("I",len(args))+p(f"{len(args)}H",*map(ti,args)))
        put(b,op+12*i,"III",si(shorty(r,args)),ti(r),lists.get(args,0))
    for i,(c,n,r,a) in enumerate(methods):
        put(b,om+8*i,"HHI",ti(c),protos.index((r,a)),si(n))
    def code(regs,ins,outs,words):
        align(b); pos = len(b)
        b.extend(p("4H2I",regs,ins,outs,0,0,len(words))+p(f"{len(words)}H",*words))
        return pos
    def call(opcode,method,*regs):
        assert len(regs)<=4 and all(0<=r<16 for r in regs)
        return [opcode | len(regs)<<12, mi(method),sum(r<<(4*i) for i,r in enumerate(regs))]
    def op11x(opcode,r): return opcode | r<<8
    def ref(opcode,r,index): return [op11x(opcode,r),index]
    # v7 and v8 are incoming p0/p1. No branch, fake Android properties, or native code.
    ctor = code(1,1,1,[*call(0x70,ct,0),0x0e])
    create = code(9,2,3,[
       *call(0x6f,oc,7,8),
       *ref(0x1a,0,si("counter")), 0x0112,             # v0=name; v1=MODE_PRIVATE=0
       *call(0x6e,gps,7,0,1), op11x(0x0c,2),         # v2=prefs
       *ref(0x1a,0,si("launches")),
       *call(0x72,get,2,0,1), op11x(0x0a,3),         # v3=prefs.getInt(key,0)
       op11x(0xd8,3),0x0103,                         # add-int/lit8 v3,v3,+1
       *call(0x72,edit,2), op11x(0x0c,4),            # v4=editor
       *call(0x72,puti,4,0,3), op11x(0x0c,4),
       *call(0x72,commit,4), op11x(0x0a,5),
       *call(0x71,string_of,3), op11x(0x0c,0),
       *ref(0x22,6,ti(tv)), *call(0x70,text_ctor,6,7),
       *call(0x6e,set_text,6,0), *call(0x6e,set_view,7,6), 0x0e])
    cd = len(b); b.extend(bytes((0,0,1,1)))
    for method,flags,at in [(my_ct,0x10001,ctor),(my_oc,4,create)]:
        b.extend(uleb(mi(method))+uleb(flags)+uleb(at))
    put(b,oclass,"8I",ti(main),1,ti(activity),0,NO,0,cd,0)
    align(b); maps = len(b)
    items = [(0,1,0),(1,len(strings),os),(2,len(types),ot),(3,len(protos),op),
             (5,len(methods),om),(6,1,oclass),(0x2002,len(strings),od),
             (0x1001,len(lists),min(lists.values())),(0x2001,2,ctor),(0x2000,1,cd),(0x1000,1,maps)]
    b.extend(p("I",len(items)))
    for kind,count,off in items: b.extend(p("HHII",kind,0,count,off))
    b[:8] = b"dex\n035\0"
    put(b,32,"20I",len(b),112,0x12345678,0,0,maps,len(strings),os,len(types),ot,
        len(protos),op,0,0,len(methods),om,1,oclass,len(b)-od,od)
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
    ap.add_argument("--out",type=Path,default=ROOT/"preferences.apk")
    path = ap.parse_args().out
    build(path)
    print("sha256",hashlib.sha256(path.read_bytes()).hexdigest(),path)

