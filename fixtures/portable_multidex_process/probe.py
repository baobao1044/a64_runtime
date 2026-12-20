"""7Q proof: two signed ZIP DEX layouts against local JVM and per-unit byte inspection."""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import runpy
import sys
import tempfile

from dex_oracle import ACTIVITY, DEX_NAMES, FIX, HERE, PREFIX, Package, checked, need, sha, width
from jvm_oracle import JDK, oracle, run

ROOT=HERE.parents[1]
RUNTIME=ROOT/"target/release/a64_runtime.exe"
CMD="apk-run-dex-multidex-verified"
TEMP=Path(os.environ["TEMP"])
AAPT=TEMP/"dot-arsc-tools-rdbjtck6/aapt2.exe"
AAPT_SHA="6bd8298aeca3597acdfa1cb971c013a53f6015746e25041d5e8b1c58f0cb21ff"
APKSIG=TEMP/"baobao-owned-apksig-891c4d2c3f68476c88e18392b3a37c48/apksig-8.3.2.jar"
APKSIG_SHA="468ee1852fa12461c6629608fe47be70e50f60be7c4744bb7f62ca48e85c0a6c"
PINS={
    "primary": "3477f38c631216ef29ec5dd7de7050b94de4461dfaff6b6ba8f7bfc246a90562",
    "secondary": "9918df8487d1304ecc3229a07db22a6de4b9b03fc7086f6280e5be8b05112136",
    "duplicate": "7948083242d2c694cc31ec919858e9502cd6126fcaa46a5b3735b5ce13619761",
    "unsigned_primary": "65a1046ae7532eecc0f9d33a661f5914bd8e09f0b86773647f5afd5e1f36be43",
    "unsigned_secondary": "adb77b90ffc1c7e4f6ef2bfa0b466d9c880d570c29ea2d90be58ed807f30593c",
}
UNITS=(
 "f65630b6c999e959e5a0e54b64cb8c802c41184b16661fb2301456518cff157a",
 "bc602aa99d592d6bbd5707fbee08f95f8f510ccb730171caf46a4e2d7bbe104b",
)
MANIFEST="af5d0c4e4ffad01a0fe872b2fa9febc45eb1ace78917787b814d08d25e8bca07"
APK_CERT="d2aeb6f9281e700b647e70e35c34afee36fef5a043265559b6f264907237d859"
TRIPLE=PREFIX+"TripleBranch;"
BOOK=PREFIX+"CounterBook;"
BRANCH=PREFIX+"Branch;"
MATH=PREFIX+"RoutingMath;"
CREATE=ACTIVITY+"::onCreate/1->void"
REPORT=ACTIVITY+"::report/0->int"
VIRTUAL=BRANCH+"::score/1->int"
OVERRIDE=TRIPLE+"::score/1->int"
STATIC=MATH+"::adjust/1->int"
DISPATCH=re.compile(r"dispatch kind=(constructor|static|virtual) caller=(\S+) pc=(\d+) "
                    r"declared=(\S+) selected=(\S+) receiver=(\S+)")
OWNER=re.compile(r"dex-def class=(L\S+;) unit=([12])")
VALUE=re.compile(r"value=(-?\d+) steps=(\d+)")


def apk(key):
    if key.startswith("unsigned_"):
        return FIX/f"portable-multidex-{key[9:]}.apk"
    return FIX/f"portable-multidex-{key}-v2.apk"


def tooling():
    host=runpy.run_path(str(HERE.parent/"portable_dex_process/jvm_oracle.py"))
    host["checked"](AAPT,AAPT_SHA)
    host["checked"](APKSIG,APKSIG_SHA)
    aapt=run([AAPT,"dump","xmltree","--file","AndroidManifest.xml",apk("primary")],HERE)
    xml=aapt.stdout.decode("utf-8").strip()
    mandatory=['A: package="com.example.fieldmultidex"', 'android:name(0x01010003)=".ReportScreen"',
               'android.intent.action.MAIN', 'android.intent.category.LAUNCHER']
    need(aapt.returncode==0 and not aapt.stderr and xml.count("E: activity ")==1 and all(t in xml for t in mandatory),
         f"binary manifest claims differ: {xml!r} {aapt.stderr!r}")
    signer_src=runpy.run_path(str(ROOT/"fixtures/private_service/build_fixture.py"))["UI"]["SIG_ROOT"]/"ApksigFixture.java"
    verified={}
    with tempfile.TemporaryDirectory(prefix="sig-verify-",dir=HERE) as temp:
        base=Path(temp)
        need(base.resolve(strict=True).parent==HERE,"signature-verify workspace not probe-owned")
        p=run([JDK/"bin/javac.exe","--release","8","-Xlint:-options","-proc:none","-g:none",
               "-cp",APKSIG,"-d",base,signer_src],base)
        need(p.returncode==0 and not p.stderr,f"could not compile independent signature verifier: {p.stderr!r}")
        for key in ("primary","secondary","duplicate"):
            p=run([JDK/"bin/java.exe","-cp",str(base)+os.pathsep+str(APKSIG),
                   "ApksigFixture","verify",apk(key)],base)
            text=p.stdout.decode("utf-8").strip()
            need(p.returncode==0 and not p.stderr and text==f"v2-only rsa2048 cert_sha256={APK_CERT} warnings=0",
                 f"independent signer verification failed for {key}: {p.stderr!r}")
            verified[key]=text
    return {"aapt2_sha256":AAPT_SHA,"apksig_sha256":APKSIG_SHA,
            "signed_input_verification":verified,"binary_manifest_xmltree":xml}


def desktop_run(apk_path,*args):
    return run([RUNTIME,CMD,apk_path,*args],ROOT)


def immutable():
    packages={}
    for k,h in PINS.items():
        raw=checked(apk(k),h)
        if not k.startswith("unsigned_"):
            packages[k]=Package(raw)
    a,b,d=(packages[k] for k in ("primary","secondary","duplicate"))
    need(a.manifest==b.manifest==d.manifest and sha(a.manifest)==MANIFEST,"three manifests must be byte-identical")
    need(tuple(a.dex_sha.values())==UNITS and tuple(b.dex_sha.values())==UNITS[::-1]
         and tuple(d.dex_sha.values())==(UNITS[0],UNITS[0]),"DEX payload swap/collision invariant differs")
    need(a.owner[ACTIVITY]==1 and b.owner[ACTIVITY]==2
         and not a.collisions and not b.collisions and set(d.collisions)=={ACTIVITY,TRIPLE},
         "inconsistent global DEX ownership behavior")
    return packages


def num_steps(package):
    # Fixture methods are straight line. The Activity/JDK framework intrinsics
    # have no guest instructions, so count only actual owned code items.
    order=[ACTIVITY+"::<init>/0->void",CREATE,BOOK+"::<init>/0->void",TRIPLE+"::<init>/0->void",
           BRANCH+"::<init>/0->void",OVERRIDE,STATIC,REPORT]
    out={}
    for t in order:
        owner=t.split("::")[0]
        _,ops=package.units[package.owner[owner]].method_defs[t]
        cursor=0
        visited=[]
        while cursor<len(ops):
            visited.append(cursor)
            op=ops[cursor]&255
            need(op not in {0x28,0x29,0x2a,0x2b,0x2c} and not 0x32<=op<=0x3d,
                 "fixture contains an unexpected branch")
            cursor+=width(op)
        need(cursor==len(ops),"unexpected instruction code length")
        out[t]=visited
    return sum(map(len,out.values())),out


def trace_rows(package,text):
    rows=[]
    known=set()
    for line in text:
        d=DISPATCH.fullmatch(line)
        need(d is not None,f"unexpected dispatch line: {line}")
        kind,caller,pc,declared,selected,receiver=d.groups()
        pc=int(pc)
        caller_unit,site=package.declared_site(caller,pc)
        need(site["kind"]==kind and site["declared"]==declared,
             f"dispatch PC does not agree with source unit's local ID: {line}")
        if kind=="virtual" and site["opcode"]=="0x6e":
            cursor=receiver
            suffix=declared.split("::",1)[1]
            found=None
            while cursor in package.owner:
                cand=f"{cursor}::{suffix}"
                loc=package.units[package.owner[cursor]].method_defs
                if cand in loc:
                    found=cand
                    break
                cursor=package.parents[cursor]
            need(found==selected,"dispatch did not resolve the virtual receiver inheritance")
        else:
            need(declared==selected,"direct/static/super call unexpectedly changed method")
        for name in (caller,declared,selected,receiver):
            cls=name.split("::",1)[0]
            if cls in package.owner:
                known.add(cls)
        rows.append({"kind":kind,"caller":caller,"pc":pc,"declared":declared,"selected":selected,
                     "receiver":receiver,"original_callsite_unit":caller_unit,
                     "original_callsite_method_id":site["local_method_id"],
                     "declared_definition":package.method_location(declared),
                     "selected_definition":package.method_location(selected)})
    init="::<init>/0->void"
    expected_sites=[
        (ACTIVITY+init,0),(CREATE,0),(CREATE,5),(BOOK+init,0),
        (CREATE,10),(TRIPLE+init,0),(BRANCH+init,0),(CREATE,25),(OVERRIDE,2),
    ]
    need([(r["caller"],r["pc"]) for r in rows]==expected_sites,
         "unexpected omissions, duplicate rows or reordering in runtime dispatch trace")
    interesting=[(r["kind"],r["caller"],r["pc"],r["declared"],r["selected"],r["receiver"]) for r in rows]
    need(("virtual",CREATE,25,VIRTUAL,OVERRIDE,TRIPLE) in interesting
         and ("static",OVERRIDE,2,STATIC,STATIC,"-") in interesting,
         "missing override or cross-unit static dispatch")
    need(sum(r["selected_definition"] is not None and
             r["selected_definition"]["unit"] != r["original_callsite_unit"] for r in rows)==3,
         "wanted three actual call edges crossing selected-definition unit boundary")
    return rows,known


def metadata(package):
    fields=[]
    for caller in (CREATE,REPORT):
        unit=package.owner[ACTIVITY]
        for pc,site in package.units[unit].sites(caller).items():
            if site["kind"]!="field": continue
            decl=site["declared"]
            owner=decl.split("->")[0]
            defining=package.owner[owner]
            fields.append({"caller":caller,"pc":pc,"field":decl,"callsite_unit":unit,
                           "callsite_local_field_id":site["local_field_id"],"definition_unit":defining,
                           "definition_local_field_id":package.units[defining].field_defs[decl]})
    need(sum(f["callsite_unit"]!=f["definition_unit"] for f in fields)==5,
         "expected cross-unit int+ref field references")
    return {
        "per_dex_sha256":{name: package.dex_sha[i] for i,name in enumerate(DEX_NAMES,1)},
        "definition_owners":package.owner,
        "unit_local_class_defs":{i:u.definitions for i,u in package.units.items()},
        "unit_local_field_definitions":{i:u.field_defs for i,u in package.units.items()},
        "cross_checked_field_sites":fields,
    }


def positive(key,package,expected,*args):
    p=desktop_run(apk(key),*args)
    need(p.returncode==0 and not p.stderr,f"{key}: CLI failure: {p.stderr!r}")
    lines=p.stdout.decode("ascii").splitlines()
    need(lines[0]==f"launcher={ACTIVITY} unit={package.owner[ACTIVITY]} dex_units=2",
         "manifest launcher ownership must follow DEX ordinal")
    cutoff=1
    owners={}
    while cutoff<len(lines)-1 and (m:=OWNER.fullmatch(lines[cutoff])):
        need(m[1] not in owners,"duplicate dex-def rows")
        owners[m[1]]=int(m[2])
        cutoff+=1
    rows,seen=trace_rows(package,lines[cutoff:-1])
    need(list(owners)==sorted(seen) and owners=={k:package.owner[k] for k in seen},
         "runtime class metadata is incomplete, unsorted or assigned to wrong unit")
    found=VALUE.fullmatch(lines[-1])
    steps,pcs=num_steps(package)
    need(found and int(found[1])==expected and int(found[2])==steps,
         f"{key}: guest value or instruction count differs from independent oracles")
    return {"oracle_value":expected,"observed_steps":steps,"receipt":lines,
            "resolved_dispatch":rows,"expected_method_pc_paths":pcs}


def reject(tag,path,args,markers):
    p=desktop_run(path,*args)
    stderr=p.stderr.decode("utf-8").strip()
    need(p.returncode>0 and not p.stdout and stderr and all(m.lower() in stderr.lower() for m in markers),
         f"{tag}: wanted fail-closed rejection, got {p.returncode} {p.stdout!r} {stderr!r}")
    return {"control":tag,"exit":p.returncode,"stdout":[],"stderr":stderr}


def proof():
    need(sys.platform=="win32" and RUNTIME.resolve(strict=True)==RUNTIME and RUNTIME.is_file(),
         "expected trusted local Windows release build")
    host=runpy.run_path(str(HERE.parent/"portable_dex_process/jvm_oracle.py"))
    binary=host["digest"](RUNTIME)
    packages=immutable()
    jvm=oracle()
    tools=tooling()
    outputs={}
    failures=[]
    for k in ("primary","secondary"):
        deck=packages[k]
        value=jvm["reference"]["after"]
        normal=positive(k,deck,value)
        exact=normal["observed_steps"]
        narrow=positive(k,deck,value,exact)
        need(normal==narrow,"explicit exact fuel changed accepted metadata")
        failures.append(reject(k+" fuel one step short",apk(k),[exact-1],["fuel"]))
        failures.append(reject(k+" unsigned",apk("unsigned_"+k),[],["NoSigningBlock"]))
        outputs[k]={"positive":normal,"exact_fuel":exact,"package_metadata":metadata(deck)}
    need(outputs["primary"]["positive"]["observed_steps"]==outputs["secondary"]["positive"]["observed_steps"],
         "slot order changed executed instruction count")
    failures.append(reject("signed duplicate classes",apk("duplicate"),[],["multi-DEX link","DuplicateClass","ReportScreen","first: 1","second: 2"]))
    with tempfile.TemporaryDirectory(prefix="invalid-apk-",dir=HERE) as temp:
        base=Path(temp)
        need(base.resolve(strict=True).parent==HERE,"tampered fixture temp not probe-owned")
        deck=packages["secondary"]
        at=deck.dex_base[2]+32
        raw=deck.raw
        changed=raw[:at]+bytes((raw[at]^1,))+raw[at+1:]
        mutant=base/"tampered.apk"
        mutant.write_bytes(changed)
        control=reject("secondary one-byte mutated DEX",mutant,[],["signature verification","DigestMismatch"])
        failures.append({**control,"changed_byte_offset":at,"tampered_sha256":sha(changed)})
    need(host["digest"](RUNTIME)==binary,"Windows release changed during measurement")
    return {
        "scope":"Two fixed signed two-DEX APK layouts; guest interpreter on ordinary Windows processes; not Android ART, framework UI, APK install, or vendor apps.",
        "completed_utc":datetime.now(timezone.utc).isoformat(),"release_sha256":binary,"command":CMD,
        "fixture_sha256":PINS,"binary_manifest_sha256":MANIFEST,"public_tools":tools,"jvm":jvm,"layouts":outputs,
        "duplicate_class_collision_map":packages["duplicate"].collisions,"negative_controls":failures,
        "android_reference":"NOT RUN: no authorized booted Android target, no adb/install/settings/device actions",
        "all_subprocesses_completed_synchronously":True,
    }


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--save",action="store_true")
    p.add_argument("--static-only",action="store_true",help="validate compiled artifacts and tool versions without runtime")
    a=p.parse_args()
    if a.static_only:
        need(not a.save,"no runtime report from a static proof")
        pkgs=immutable()
        d={k:metadata(pkgs[k]) for k in ("primary","secondary")}
        print(json.dumps({"metadata":d,"steps":num_steps(pkgs["primary"])[0],"tools":tooling(),"jvm":oracle()},indent=2))
    else:
        out=json.dumps(proof(),indent=2,ensure_ascii=True)+"\n"
        if a.save: (HERE/"windows-proof.json").write_text(out,encoding="utf-8")
        print(out,end="")
