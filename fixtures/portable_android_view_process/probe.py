"""Windows 7R proof: signed owned literal and resource-selected TextView SVGs."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import runpy
import sys
import tempfile

from artifacts import HOST, VARIANTS, apk, digest, inspect, multidex
from references import DECOY, MASK_SHA256, TEXT
from svg_oracle import expected_rows, need, receipt, rows_from

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[1]
RUNTIME=ROOT/"target/release/a64_runtime.exe"
CMD="apk-portable-text-verified"
run=HOST["run"]


def invoke(path,pin,*args):
    return run([RUNTIME,CMD,path,pin,*args],ROOT)


def positive(key,pin,*args,path=None,unit=1,units=1):
    s=invoke(apk(key) if path is None else path,pin,*args)
    need(s.returncode==0,f"{key}: CLI failed {s.returncode}; {s.stderr!r}")
    got=rows_from(s.stdout,TEXT[key])
    need(got!=[DECOY],"rendered the separate manifest label")
    stats=receipt(s.stderr)
    need(stats["dex_units"]==units and stats["launcher_unit"]==unit,"wrong authenticated launcher unit receipt")
    return {"actual_rows":got,"reference_rows":expected_rows(TEXT[key]),
            "source_svg_sha256":digest(s.stdout),"receipt":stats,"receipt_text":s.stderr.decode("ascii").strip()},s.stdout


def reject(name,path,pin,args=(),markers=()):
    out=invoke(path,pin,*args)
    e=out.stderr.decode("utf-8").strip()
    need(out.returncode>0 and not out.stdout and e and all(m.lower() in e.lower() for m in markers),
         f"{name}: expected no stdout, got {out.returncode} {out.stdout!r} {e!r}")
    return {"case":name,"exit_code":out.returncode,"stdout":[],"stderr":e}


def evidence(with_pixels):
    need(sys.platform=="win32" and RUNTIME.resolve(strict=True)==RUNTIME and RUNTIME.is_file(),
         "expected the project release executable for Windows")
    before=HOST["digest"](RUNTIME)
    p,artifacts=inspect()
    pins={k:p["variants"][k]["apk_sha256"][apk(k).name] for k in VARIANTS}
    reported={}
    svgs={}
    policy=[]
    for k in TEXT:
        report,blob=positive(k,pins[k])
        cutoff=report["receipt"]["steps"]
        from_units=sum(len(code) for code in artifacts[k]["view"]["guest_code"].values())
        need(cutoff==from_units and cutoff>1,f"{k}: receipt count not equal to the exact straight-line DEX path")
        edge,edge_blob=positive(k,pins[k],cutoff)
        need(edge==report and edge_blob==blob,"same guest with exact receipt fuel changed")
        policy.append(reject(k+" one step short",apk(k),pins[k],(cutoff-1,),("Fuel",)))
        policy.append(reject(k+" unsigned",apk(k,False),p["variants"][k]["apk_sha256"][apk(k,False).name],
                             markers=("signature verification","NoSigningBlock")))
        reported[k]=report
        svgs[f"preview-{k}.svg"]=blob
    need(len({x["source_svg_sha256"] for x in reported.values()})==3,"different guest values collapsed into identical SVGs")
    multi={}
    for k,meta in multidex(artifacts).items():
        file=meta.pop("path")
        pin=meta["apk_sha256"]
        output,svg=positive(k,pin,path=file,unit=2,units=2)
        exact=reported[k]["receipt"]["steps"]
        need(output["receipt"]["steps"]==exact and svg==svgs[f"preview-{k}.svg"],
             "same DEX from unit 2 changed output byte or fuel count")
        edge,check=positive(k,pin,exact,path=file,unit=2,units=2)
        need(edge==output and check==svg,"exact fuel for secondary Activity differs")
        policy.append(reject(k+" secondary DEX one step short",file,pin,(exact-1,),("Fuel",)))
        multi[k]={"immutable_layout":meta,"positive":output}
    policy.append(reject("wrong pin",apk("literal"),"00"*32,markers=("authorized byte pin",)))
    policy.append(reject("signed missing resource",apk("wrong-resource"),pins["wrong-resource"],markers=("InvalidResource",)))
    policy.append(reject("signed TextView never attached",apk("nonattached"),pins["nonattached"],markers=("MissingAttachment",)))
    policy.append(reject("invalid fuel zero",apk("literal"),pins["literal"],(0,),("fuel",)))
    policy.append(reject("fuel above cap",apk("literal"),pins["literal"],(4097,),("fuel",)))
    policy.append(reject("non-hex byte pin",apk("literal"),"x"*64,markers=("pin",)))
    with tempfile.TemporaryDirectory(prefix="owned-invalid-",dir=HERE) as temp:
        base=Path(temp)
        need(base.resolve(strict=True).parent==HERE,"tampered artifact workspace escaped scope")
        owned=artifacts["literal"]
        raw=owned["archive"]
        at=owned["dex_payload_offset"]+32
        changed=raw[:at]+bytes((raw[at]^1,))+raw[at+1:]
        saved=base/"tampered.apk"
        saved.write_bytes(changed)
        isolated=reject("one-byte changed signed literal DEX",saved,pins["literal"],
                        markers=("signature verification","DigestMismatch"))
        policy.append({**isolated,"changed_byte_offset":at,"changed_apk_sha256":digest(changed)})
    images={}
    gpu=None
    if with_pixels:
        from pixels import render
        gpu,images=render(reported,MASK_SHA256)
    need(HOST["digest"](RUNTIME)==before,"release changed mid-test")
    return {"scope":"Owned APK guest TextView content to strict host SVG and optional Windows offscreen glyph rendering. "
                    "Not Android layout/compositor or vendor app support.",
            "completed_utc":datetime.now(timezone.utc).isoformat(),
            "command":CMD,"windows_release_sha256":before,
            "apk_signing_provenance":p["variants"],"fixture_byte_pins":pins,
            "fixture_tool_versions":{k:p[k] for k in ("javac","d8","aapt2")},"fixture_tool_sha256":p["tool_sha256"],
            "host_python":sys.version,
            "immutable_artifacts":{v:artifacts[v]["view"] for v in VARIANTS},
            "positive":reported,"secondary_dex_additional":multi,"negative_controls":policy,"offscreen_windows_gles":gpu,
            "android_reference":"NOT RUN; no authorized booted device and no adb/install/settings changes",
            "all_children_completed_synchronously":True},svgs,images


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--save",action="store_true")
    p.add_argument("--static-only",action="store_true")
    p.add_argument("--no-pixels",action="store_true",help="no host GLES readback")
    a=p.parse_args()
    if a.static_only:
        need(not a.save,"static inspection does not produce runtime evidence")
        _,pkgs=inspect()
        print(json.dumps({k:pkgs[k]["view"] for k in VARIANTS},ensure_ascii=True,indent=2))
    else:
        out,svgs,images=evidence(not a.no_pixels)
        result=json.dumps(out,ensure_ascii=True,indent=2)+"\n"
        if a.save:
            for name,s in svgs.items(): (HERE/name).write_bytes(s)
            for name,image in images.items(): image.save(HERE/name)
            (HERE/"windows-proof.json").write_text(result,encoding="utf-8")
        print(result,end="")
