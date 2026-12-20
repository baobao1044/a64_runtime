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
PKG = "com.example.heartbeat"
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
    act,bun,h="Landroid/app/Activity;","Landroid/os/Bundle;","Landroid/os/Handler;"
    m,t="Lcom/example/heartbeat/MainActivity;","Lcom/example/heartbeat/Tick;"
    obj,run="Ljava/lang/Object;","Ljava/lang/Runnable;"
    def ctor(cl): return (cl,"<init>","V",())
    def oncreate(cl): return (cl,"onCreate","V",(bun,))
    post=(h,"postDelayed","Z",(run,"J"))
    tick=(t,"run","V",())
    rows=[ctor(c) for c in (act,h,m,t,obj)] + [oncreate(act),oncreate(m),post,tick]
    types=sorted({x for c,n,r,a in rows for x in (c,r,*a)}|{"I"})
    ti=types.index
    def shorty(r,a): return "".join("L" if x[0] in "[L" else x for x in (r,*a))
    protos=sorted({(r,a) for c,n,r,a in rows},key=lambda v:(ti(v[0]),tuple(map(ti,v[1]))))
    strings=sorted(set(types)|{r[1] for r in rows}|{shorty(*q) for q in protos}|{"count"})
    si=strings.index
    methods=sorted(rows,key=lambda q:(ti(q[0]),si(q[1]),protos.index(q[2:])))
    mi=methods.index
    os=112; ot=os+4*len(strings); op=ot+4*len(types); of=op+12*len(protos)
    om=of+8; oc=om+8*len(methods); od=oc+64
    b=bytearray(od)
    for i,s in enumerate(strings):
        put(b,os+4*i,"I",len(b)); b.extend(uleb(len(s))+s.encode("ascii")+b"\0")
    for i,s in enumerate(types): put(b,ot+4*i,"I",si(s))
    lists={}
    for args in sorted({a for r,a in protos if a}|{(run,)},key=lambda x:tuple(map(ti,x))):
        align(b); lists[args]=len(b); b.extend(p("I",len(args))+p(f"{len(args)}H",*map(ti,args)))
    for i,(r,a) in enumerate(protos): put(b,op+12*i,"III",si(shorty(r,a)),ti(r),lists.get(a,0))
    put(b,of,"HHI",ti(t),ti("I"),si("count"))
    for i,(c,n,r,a) in enumerate(methods): put(b,om+8*i,"HHI",ti(c),protos.index((r,a)),si(n))
    def call(opcode,meth,*rs):
        assert len(rs)<=4 and all(0<=v<16 for v in rs)
        return [opcode | (len(rs)<<12),mi(meth),sum(v<<(4*i) for i,v in enumerate(rs))]
    codeoffs={}
    def code(meth,regs,ins,outs,words):
        align(b); codeoffs[meth]=len(b)
        b.extend(p("4H2I",regs,ins,outs,0,0,len(words))+p(f"{len(words)}H",*words))
    code(ctor(m),1,1,1,[*call(0x70,ctor(act),0),0x0e])
    words=[*call(0x6f,oncreate(act),4,5),0x0022,ti(h),*call(0x70,ctor(h),0),
           0x0122,ti(t),*call(0x70,ctor(t),1)]
    for delay in (1000,2000,3000):
        words.extend([0x0216,delay,*call(0x6e,post,0,1,2,3)])
    code(oncreate(m),6,2,4,words+[0x0e])
    code(ctor(t),1,1,1,[*call(0x70,ctor(obj),0),0x0e])
    code(tick,2,1,0,[0x0060,0,0x00d8,0x0100,0x0067,0,0x0e])
    cd0=len(b)
    for i,(cl,sup,itf,vm,vflags) in enumerate([(m,act,0,oncreate(m),4),(t,obj,lists[(run,)],tick,1)]):
        cd=len(b); b.extend(bytes((int(cl==t),0,1,1)))
        if cl==t: b.extend(uleb(0)+uleb(0x09))  # public static count, no static_values => 0
        for meth,flags in [(ctor(cl),0x10001),(vm,vflags)]:
            b.extend(uleb(mi(meth))+uleb(flags)+uleb(codeoffs[meth]))
        put(b,oc+32*i,"8I",ti(cl),1,ti(sup),itf,NO,0,cd,0)
    align(b); maps=len(b)
    items=[(0,1,0),(1,len(strings),os),(2,len(types),ot),(3,len(protos),op),(4,1,of),
           (5,len(methods),om),(6,2,oc),(0x2002,len(strings),od),(0x1001,len(lists),min(lists.values())),
           (0x2001,4,min(codeoffs.values())),(0x2000,2,cd0),(0x1000,1,maps)]
    b.extend(p("I",len(items)))
    for k,num,at in items: b.extend(p("HHII",k,0,num,at))
    b[:8]=b"dex\n035\0"
    put(b,32,"20I",len(b),112,0x12345678,0,0,maps,len(strings),os,len(types),ot,len(protos),op,
        1,of,len(methods),om,2,oc,len(b)-od,od)
    b[12:32]=hashlib.sha1(b[32:]).digest();put(b,8,"I",zlib.adler32(b[12:])&NO)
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
    ap.add_argument("--out",type=Path,default=ROOT/"heartbeat.apk")
    path = ap.parse_args().out
    build(path)
    print("sha256",hashlib.sha256(path.read_bytes()).hexdigest(),path)

