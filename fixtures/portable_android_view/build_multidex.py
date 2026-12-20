"""Optional 7R secondary-DEX launcher pair, reusing the verified resource payload."""
import argparse
import json
import os
from pathlib import Path
import runpy
import tempfile

ROOT=Path(__file__).resolve().parent
BASE=runpy.run_path(str(ROOT/"build_fixture.py"))
MULTI=runpy.run_path(str(ROOT.parent/"portable_multidex"/"build_fixture.py"))
run,pin,sha,require,members,oracle=(BASE[k] for k in ("run","pin","sha","require","members","oracle"))
UI,SIG,ARSC=(BASE[k] for k in ("UI","SIG","ARSC"))
pack=MULTI["pack"]
MANIFEST="AndroidManifest.xml"
PLAN=("resource-a","resource-b")


def main():
    cli=argparse.ArgumentParser(description=__doc__)
    for k in ("jdk","d8","aapt2","android-jar","apksig"):
        cli.add_argument("--"+k,type=lambda v:Path(v).resolve(),required=True)
    a=cli.parse_args()
    for k in ("java","javac","keytool"):
        setattr(a,k,a.jdk/f"bin/{k}.exe")
    for k,v in {"d8":UI["D8_SHA"],"aapt2":ARSC["AAPT2_SHA"],
                "android_jar":ARSC["ANDROID_JAR_SHA"],"apksig":SIG["JAR_SHA256"]}.items():
        pin(getattr(a,k),v)
    base_hashes=json.loads((ROOT/"provenance.json").read_text(encoding="utf-8"))["variants"]
    with tempfile.TemporaryDirectory(prefix="portable-view-multi-",dir=ROOT) as td:
        work=Path(td)
        classes,out,signer=(work/n for n in ("classes","dex","signer"))
        for p in (classes,out,signer):
            p.mkdir()
        run(a.javac,"--release",8,"-g:none","-d",classes,ROOT/"src"/"inert"/"ArchiveMarker.java")
        actual,=classes.rglob("*.class")
        run(a.java,"-cp",a.d8,"com.android.tools.r8.D8","--release","--min-api",21,
            "--lib",a.android_jar,"--output",out,actual)
        marker=(out/"classes.dex").read_bytes()
        inspect=runpy.run_path(str(ROOT/"inspect_dex.py"))["inspect"]
        listing=inspect(marker)
        owners=[line.split()[1] for line in listing.splitlines() if line.startswith("class ")]
        require(owners==["Lcom/example/portableviewresource/ArchiveMarker;"],"wrong primary DEX membership")
        run(a.javac,"--release",8,"-g:none","-cp",a.apksig,"-d",signer,UI["SIG_ROOT"]/"ApksigFixture.java")
        sig=[a.java,"-cp",f"{signer}{os.pathsep}{a.apksig}","ApksigFixture"]
        key=work/"fixture-only.p12"
        run(a.keytool,"-genkeypair","-keyalg","RSA","-keysize",2048,"-sigalg","SHA256withRSA",
            "-storetype","PKCS12","-storepass","fixture-only","-keypass","fixture-only",
            "-dname","CN=Owned 7R Secondary Launcher","-validity",365,"-alias","fixture",
            "-keystore",key,"-noprompt")
        results={"scope":"Artifact and signature checks, no Android execution",
                 "classes.dex":sha(marker),"variants":{}}
        outs={"multidex-primary-classes-dex.txt":listing.encode()}
        payloads=[]
        for v in PLAN:
            source=ROOT/f"portable-view-{v}.apk"
            require(sha(source.read_bytes())==base_hashes[v]["apk_sha256"][source.name],
                    "base verified fixture file changed")
            files=members(source)
            payload={MANIFEST:files[MANIFEST],"classes.dex":marker,
                     "classes2.dex":files["classes.dex"],"resources.arsc":files["resources.arsc"]}
            unsigned=work/f"portable-view-{v}-multidex.apk"
            check=work/"repeat.apk"
            pack(unsigned,payload)
            pack(check,payload)
            require(unsigned.read_bytes()==check.read_bytes(),"non-reproducible APK packing")
            signed=work/f"portable-view-{v}-multidex-v2.apk"
            run(*sig,"sign",key,unsigned,signed)
            observed=run(*sig,"verify",signed)
            cert=SIG["check_v2_block"](signed.read_bytes())["signer_cert_der_sha256"]
            require(observed == f"v2-only rsa2048 cert_sha256={cert} warnings=0"
                    and members(signed)==members(unsigned)==payload
                    and oracle(a,source,v)==oracle(a,signed,v)==oracle(a,unsigned,v),
                    "signed multidex payload or independent verification mismatch")
            outs[unsigned.name],outs[signed.name]=unsigned.read_bytes(),signed.read_bytes()
            results["variants"][v]={"apk_sha256":{p.name:sha(p.read_bytes()) for p in (unsigned,signed)},
                                    "payload_sha256":{n:sha(data) for n,data in payload.items()},
                                    "reference_apksig_checked_api":[24,27],
                                    "reference_apksig":observed}
            payloads.append(payload)
        require(all(payloads[0][n]==payloads[1][n] for n in (MANIFEST,"classes.dex","classes2.dex"))
                and payloads[0]["resources.arsc"]!=payloads[1]["resources.arsc"],"mutated A/B payloads")
        outs["multidex-provenance.json"]=(json.dumps(results,indent=2)+"\n").encode()
        for n,data in outs.items():
            p=ROOT/n
            require(not p.exists() or p.read_bytes()==data,f"will not replace {p.name}")
        for n,data in outs.items():
            (ROOT/n).write_bytes(data)
        print(json.dumps(results,indent=2))


if __name__=="__main__":
    main()
