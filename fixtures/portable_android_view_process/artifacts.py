"""Decode the fixed installed-first-party sample archives without using the runtime."""
import hashlib
import io
import json
import os
from pathlib import Path
import re
import runpy
import struct
from zipfile import ZIP_STORED, ZipFile

from references import DECOY, DECOY_ID, RESOURCE_ID, TEXT
from svg_oracle import need

HERE=Path(__file__).resolve().parent
FIX=HERE.parent/"portable_android_view"
HOST=runpy.run_path(str(HERE.parent/"portable_dex_process/jvm_oracle.py"))
LAYOUT=runpy.run_path(str(HERE.parent/"portable_multidex_process/dex_oracle.py"))
unpack=LAYOUT["unpack"]
leb=LAYOUT["leb"]
width=LAYOUT["width"]
read_pinned=LAYOUT["checked"]
run=HOST["run"]
AAPT=Path(os.environ["TEMP"])/"dot-arsc-tools-rdbjtck6/aapt2.exe"
AAPT_SHA="6bd8298aeca3597acdfa1cb971c013a53f6015746e25041d5e8b1c58f0cb21ff"
PROVENANCE_SHA="8b402235a8f2f1647eb0a2a6f8d34392731dfb247a4a858c4a543fd6a49bce48"
VARIANTS=("literal","resource-a","resource-b","wrong-resource","nonattached")
RESOURCE=("resource-a","resource-b","wrong-resource")
PKG_LITERAL="com.example.portableviewliteral"
PKG_RES="com.example.portableviewresource"
DEX="classes.dex"
MANIFEST="AndroidManifest.xml"
TABLE="resources.arsc"


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def apk(key,signed=True):
    return FIX/f"portable-view-{key}{'-v2' if signed else ''}.apk"


def provenance():
    raw=read_pinned(HERE/"fixture-pins.json",PROVENANCE_SHA)
    parsed=json.loads(raw)
    need(tuple(sorted(parsed["variants"]))==tuple(sorted(VARIANTS)),"unexpected fixture provenance keys")
    return parsed


def dex_ops(dex):
    need(dex[:8]==b"dex\n035\0" and unpack(dex,32,"I")[0]==len(dex),"unexpected D8 DEX")
    def table(off,fmt):
        n,p=unpack(dex,off,"II")
        need(n<=192,"too many fixed-fixture DEX entries")
        stride=struct.calcsize("<"+fmt)
        return [unpack(dex,p+i*stride,fmt) for i in range(n)]
    strings=[]
    for p, in table(56,"I"):
        utf16,start=leb(dex,p)
        end=dex.index(0,start)
        v=dex[start:end].decode("utf-8")
        need(len(v.encode("utf-16le"))//2==utf16,"unexpected sample string format")
        strings.append(v)
    typ=[strings[i] for i, in table(64,"I")]
    protos=[]
    for _,ret,args in table(72,"III"):
        vals=""
        if args:
            (n,)=unpack(dex,args,"I")
            need(n<=8,"oversize sample prototype")
            vals="".join(typ[i] for i in unpack(dex,args+4,f"{n}H"))
        protos.append(f"({vals}){typ[ret]}")
    methods=[f"{typ[c]}->{strings[s]}{protos[p]}" for c,p,s in table(88,"HHI")]
    cls=table(96,"8I")
    need(len(cls)==1 and typ[cls[0][2]]=="Landroid/app/Activity;","expected one owned Activity definition")
    descriptor=typ[cls[0][0]]
    code=cls[0][6]
    counts=[]
    for _ in range(4):
        val,code=leb(dex,code)
        counts.append(val)
    need(counts==[0,0,1,1],"unexpected fields/methods for owned Activity")
    captured={}
    for set_size in counts[2:]:
        idx=0
        for _ in range(set_size):
            delta,code=leb(dex,code)
            idx+=delta
            flags,code=leb(dex,code)
            off,code=leb(dex,code)
            _,_,_,tries,_,n=unpack(dex,off,"4H2I")
            need(tries==0 and 0<n<=64,"fixture instruction/handler budget")
            words=unpack(dex,off+16,f"{n}H")
            method=methods[idx]
            pc=0
            ops=[]
            while pc<len(words):
                op=words[pc]&255
                size=width(op)
                need(pc+size<=len(words),"truncated signed instruction")
                row={"pc":pc,"opcode":f"0x{op:02x}"}
                if op==0x1a:
                    row.update(local_string_id=words[pc+1],text=strings[words[pc+1]])
                elif op==0x14:
                    row["constant"]=words[pc+1]|(words[pc+2]<<16)
                elif 0x6e<=op<=0x72:
                    row.update(local_method_id=words[pc+1],target=methods[words[pc+1]])
                ops.append(row)
                pc+=size
            captured[method]=ops
    launcher=descriptor+"->onCreate(Landroid/os/Bundle;)V"
    need(launcher in captured,"missing owned onCreate")
    return descriptor,captured


def artifact(key,meta):
    sign=apk(key)
    raw=read_pinned(sign,meta["apk_sha256"][sign.name])
    uns=apk(key,False)
    unsigned=read_pinned(uns,meta["apk_sha256"][uns.name])
    def read_members(bits):
        with ZipFile(io.BytesIO(bits)) as z:
            names=z.namelist()
            need(set(names)=={DEX,MANIFEST,TABLE} and len(names)==3,"unexpected archive members")
            result={}
            at=None
            for path in names:
                m=z.getinfo(path)
                need(m.compress_type==ZIP_STORED and 0<m.file_size<=65536,"unexpected ZIP payload")
                result[path]=z.read(m)
                if path==DEX:
                    s,n,x=unpack(bits,m.header_offset,"I22xHH")
                    at=m.header_offset+30+n+x
                    need(s==0x04034b50 and bits[at:at+m.file_size]==result[DEX],"DEX stored byte origin differs")
        return result,at
    data,off=read_members(raw)
    need(data==read_members(unsigned)[0],"signed/unsigned payload mismatch")
    actual_sha={k:digest(v) for k,v in data.items()}
    need(actual_sha==meta["payload_sha256"],"provenance payload digests differ")
    descriptor,ops=dex_ops(data[DEX])
    key_method=descriptor+"->onCreate(Landroid/os/Bundle;)V"
    enter=ops[key_method]
    calls=[i["target"] for i in enter if "target" in i]
    lookup=any(t.endswith("->getString(I)Ljava/lang/String;") for t in calls)
    need(lookup==(key in RESOURCE)
         and any(t.endswith("->setText(Ljava/lang/CharSequence;)V") for t in calls)
         and any(t.endswith("->setContentView(Landroid/view/View;)V") for t in calls)==(key!="nonattached"),
         "guest API shape differs")
    if lookup:
        need([row["constant"] for row in enter if "constant" in row]==[RESOURCE_ID],
             "resource DEX doesn't request the independent stable ID")
    else:
        need([row["text"] for row in enter if "text" in row]==[TEXT["literal"]],
             "literal is not from owned DEX const-string")
    return {"archive":raw,"data":data,"dex_payload_offset":off,
            "view":{"descriptor":descriptor,"guest_code":ops,"payload_sha256":actual_sha}}


def aapt_verify(key):
    HOST["checked"](AAPT,AAPT_SHA)
    xml=run([AAPT,"dump","xmltree","--file",MANIFEST,apk(key)],HERE)
    tab=run([AAPT,"dump","resources",apk(key)],HERE)
    need(xml.returncode==tab.returncode==0 and not xml.stderr and not tab.stderr,"local AAPT2 oracle failed")
    meta,table=xml.stdout.decode("utf-8"),tab.stdout.decode("utf-8")
    pkg=PKG_RES if key in RESOURCE else PKG_LITERAL
    name="ResourceScreen" if key in RESOURCE else "UnicodeScreen"
    need(f'A: package="{pkg}"' in meta and f'android:name(0x01010003)=".{name}"' in meta
         and meta.count("E: activity ")==1 and "android.intent.category.LAUNCHER" in meta,
         "owned manifest selects wrong launcher")
    if key in RESOURCE:
        need(re.search(r"android:label\(0x01010001\)=@0x7f010000",meta) is not None,
             "separate manifest resource decoy missing")
        need(f"0x{DECOY_ID:08x}" in table and DECOY in table,"resource decoy doesn't match input contract")
        if key=="wrong-resource":
            need(f"0x{RESOURCE_ID:08x}" not in table,"missing resource unexpectedly found")
        else:
            start=table.index(f"0x{RESOURCE_ID:08x}")
            selected=table[start:]
            need("guest_caption" in selected and TEXT[key] in selected,
                 "AAPT2 didn't resolve independent caption")
    return {"binary_manifest_xmltree":meta.strip(),"resources_dump":table.strip()}


def inspect():
    p=provenance()
    buf={k:artifact(k,p["variants"][k]) for k in VARIANTS}
    a,b,c=[buf[k] for k in RESOURCE]
    need(a["data"][DEX]==b["data"][DEX]==c["data"][DEX]
         and a["data"][MANIFEST]==b["data"][MANIFEST]==c["data"][MANIFEST]
         and len({x["data"][TABLE] for x in (a,b,c)})==3,"resource proof must isolate ARSC")
    for v in VARIANTS:
        buf[v]["view"]["independent_aapt"] = aapt_verify(v)
    return p,buf
MULTI={
    "resource-a":"d18ba71e57b798683d41af56aef8ceaa09cdf5882f7a558a62964656c8528828",
    "resource-b":"f435a33e94c72a1b4cc27b5ec20a905bf8d58b36ae1b1552a7c389a144eea7ca",
}


def multidex(artifacts):
    results={}
    shared=None
    for key,pin in MULTI.items():
        path=FIX/f"portable-view-{key}-multidex-v2.apk"
        raw=read_pinned(path,pin)
        with ZipFile(io.BytesIO(raw)) as z:
            names=z.namelist()
            need(set(names)=={DEX,"classes2.dex",MANIFEST,TABLE} and len(names)==4,"wrong multidex ZIP members")
            for member in z.infolist():
                need(0<member.file_size<=65536 and member.compress_type==ZIP_STORED,"unexpected multidex storage")
            marker=z.read(DEX)
            if shared is not None:
                need(shared==marker,"A/B primary DEX changed")
            shared=marker
            defs=LAYOUT["Dex"](marker).definitions
            descriptor=artifacts[key]["view"]["descriptor"]
            need(len(defs)==1 and descriptor not in defs and next(iter(defs)).endswith("/ArchiveMarker;"),
                 f"classes.dex is not the separate inert definition: {defs!r}")
            single=artifacts[key]["data"]
            need(z.read("classes2.dex")==single[DEX] and z.read(MANIFEST)==single[MANIFEST]
                 and z.read(TABLE)==single[TABLE],"secondary launcher DEX or payload differs from singleton")
            results[key]={"path":path,"apk_sha256":pin,"manifest_sha256":digest(single[MANIFEST]),
                          "resource_sha256":digest(single[TABLE]),"classes_dex_sha256":digest(marker),
                          "classes_dex_owners":list(defs),"classes2_dex_sha256":digest(single[DEX]),
                          "classes2_dex_launcher":descriptor}
    return results
