"""Offline build for portable Android text fixture positives and negatives."""
import argparse
import json
import os
from pathlib import Path
import runpy
import tempfile

ROOT = Path(__file__).resolve().parent
PS = runpy.run_path(str(ROOT.parent/"private_service"/"build_fixture.py"))
UI, SIG, ARSC = PS["UI"], PS["SIG"], PS["ARSC"]
run, pin, sha, require, members = (PS[k] for k in ("run","pin","sha","require","members"))
VARIANTS = ("literal", "resource-a", "resource-b", "wrong-resource", "nonattached")
EXPECTED = {"literal": 'Chào thế giới ☀ <tag>& "7R"',
            "resource-a": "Café 58 ☀ <a>& A", "resource-b": "Chào 73 ☂ <b>& B"}
TEXT_ID = 0x7f010001
LABEL_ID = 0x7f010000
MANIFEST = "AndroidManifest.xml"
DEX = "classes.dex"
RESOURCES = "resources.arsc"


def resource(variant):
    return variant in ("resource-a","resource-b","wrong-resource")


def build(args, work):
    work.mkdir()
    artifacts = {}
    for variant in VARIANTS:
        area = work/variant
        area.mkdir()
        linked, gen, classes, dexout = area/"linked.apk", area/"gen", area/"classes", area/"dex"
        for folder in (gen, classes, dexout):
            folder.mkdir()
        kind = "resource" if resource(variant) else "literal"
        manifest = ROOT/"src"/kind/MANIFEST
        call = [args.aapt2,"link","-o",linked,"-I",args.android_jar,"--manifest",manifest]
        if kind == "resource":
            key = {"resource-a":"a","resource-b":"b","wrong-resource":"missing"}[variant]
            values = ROOT/f"res-{key}"/"values"/"strings.xml"
            run(args.aapt2,"compile","--source-path","res/values/strings.xml","-o",area,values)
            flat, = area.glob("*.flat")
            call += ["--stable-ids", ROOT/"src"/kind/"stable-ids.txt", "--java",gen, "-0","arsc",flat]
        run(*call)
        payload = members(linked)
        require(set(payload) == {MANIFEST,RESOURCES}, "unexpected AAPT2 members")
        if variant == "wrong-resource":
            # The only change is removal of the selected slot from resources.arsc.
            # Use the original caller bytes, since ResourceScreen mentions absent R.string now.
            dex = members(artifacts["resource-a"])[DEX]
        else:
            java_kind = "nonattached" if variant == "nonattached" else kind
            name = "ResourceScreen" if kind == "resource" else "UnicodeScreen"
            sources = [ROOT/"src"/java_kind/f"{name}.java", *sorted(gen.rglob("*.java"))]
            run(args.javac,"--release",8,"-g:none","-encoding","UTF-8","-cp",args.android_jar,
                "-d",classes,*sources)
            # AAPT2's int constant is directly inlined by javac. No R class is a
            # root DEX member or needed for resource selection at execution time.
            program, = classes.rglob(f"{name}.class")
            run(args.java,"-cp",args.d8,"com.android.tools.r8.D8","--release","--min-api",21,
                "--lib",args.android_jar,"--output",dexout,program)
            dex = (dexout/DEX).read_bytes()
        out = area/f"portable-view-{variant}.apk"
        UI["pack"](out,(payload[MANIFEST],dex,payload[RESOURCES]))
        artifacts[variant] = out
    return artifacts


def oracle(a, apk, variant):
    xml = run(a.aapt2,"dump","xmltree","--file",MANIFEST,apk)
    resources = run(a.aapt2,"dump","resources",apk)
    cls = "ResourceScreen" if resource(variant) else "UnicodeScreen"
    package = "com.example.portableviewresource" if resource(variant) else "com.example.portableviewliteral"
    require(f'A: package="{package}"' in xml and xml.count("E: activity ") == 1
            and all(s in xml for s in (f'android:name(0x01010003)=".{cls}"', "exported(0x01010010)=true",
                                       "android.intent.action.MAIN","android.intent.category.LAUNCHER"))
            and not any("E: "+n in xml for n in ("uses-permission","service","receiver","provider")),
            "wrong AAPT2 launcher")
    if resource(variant):
        require(f'"{EXPECTED.get(variant,"- absent -")}"' not in xml, "guest string leaked into manifest")
        require(f"android:label(0x01010001)=@0x{LABEL_ID:08x}" in xml
                and f"resource 0x{LABEL_ID:08x} string/app_title" in resources
                and '"Resource manifest decoy"' in resources, "wrong AAPT2 decoy")
        if variant == "wrong-resource":
            require(f"resource 0x{TEXT_ID:08x}" not in resources and "guest_caption" not in resources,
                    "wrong-resource control unexpectedly contains selected ID")
        else:
            require(f"resource 0x{TEXT_ID:08x} string/guest_caption" in resources
                    and EXPECTED[variant] in resources, f"AAPT2 did not decode exact string:\n{resources}")
    else:
        require('Literal manifest decoy' in xml, "missing literal decoy")
    return xml + "\n", resources + "\n"


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for n in ("jdk","d8","aapt2","android-jar","apksig","out","compare"):
        ap.add_argument("--"+n,type=lambda p:Path(p).resolve(),required=n!="compare")
    a=ap.parse_args()
    require(a.out.is_dir(),"--out must already exist")
    for n in ("java","javac","keytool"):
        setattr(a,n,a.jdk/f"bin/{n}.exe")
    tools={"d8":UI["D8_SHA"],"aapt2":ARSC["AAPT2_SHA"],
           "android_jar":ARSC["ANDROID_JAR_SHA"],"apksig":SIG["JAR_SHA256"]}
    for n,digest in tools.items():
        pin(getattr(a,n),digest)
    inspect=runpy.run_path(str(ROOT/"inspect_dex.py"))["inspect"]
    with tempfile.TemporaryDirectory(prefix="portable-view-",dir=a.out) as td:
        work=Path(td)
        first,repeat=build(a,work/"one"),build(a,work/"two")
        files={k:members(v) for k,v in first.items()}
        ra,rb,missing=(files[k] for k in ("resource-a","resource-b","wrong-resource"))
        require(ra[DEX] == rb[DEX] == missing[DEX]
                and ra[MANIFEST] == rb[MANIFEST] == missing[MANIFEST]
                and len({ra[RESOURCES],rb[RESOURCES],missing[RESOURCES]})==3,
                "resource proof must differ only in resource payload")
        require(files["literal"][MANIFEST] == files["nonattached"][MANIFEST]
                and files["literal"][RESOURCES] == files["nonattached"][RESOURCES]
                and files["literal"][DEX] != files["nonattached"][DEX],
                "nonattached should only change DEX")
        listings={k:inspect(v[DEX]) for k,v in files.items()}
        for k,listing in listings.items():
            require("Landroid/app/Activity;->onCreate(Landroid/os/Bundle;)V" in listing
                    and "Landroid/widget/TextView;-><init>(Landroid/content/Context;)V" in listing
                    and "Landroid/widget/TextView;->setText(Ljava/lang/CharSequence;)V" in listing
                    and ("->setContentView(Landroid/view/View;)V" in listing) == (k!="nonattached")
                    and ("->getString(I)Ljava/lang/String;" in listing) == resource(k),
                    f"unexpected compiler instruction/reference profile: {k}")
        require(json.dumps(EXPECTED["literal"],ensure_ascii=False) in listings["literal"],
                "literal DEX differs from expected string")
        require("#0x7f010001" in listings["resource-a"],"resource DEX selected wrong const")

        signer_dir=work/"signer"
        signer_dir.mkdir()
        run(a.javac,"--release",8,"-g:none","-cp",a.apksig,"-d",signer_dir,UI["SIG_ROOT"]/"ApksigFixture.java")
        sig=[a.java,"-cp",f"{signer_dir}{os.pathsep}{a.apksig}","ApksigFixture"]
        key=work/"fixture-only.p12"
        run(a.keytool,"-genkeypair","-keyalg","RSA","-keysize",2048,"-sigalg","SHA256withRSA",
            "-storetype","PKCS12","-storepass","fixture-only","-keypass","fixture-only",
            "-dname","CN=Owned Portable View Fixtures","-validity",365,"-alias","fixture",
            "-keystore",key,"-noprompt")
        outputs={}
        report={"scope":"AAPT2/D8 and apksig artifact verification; no Android execution",
                "javac":run(a.javac,"-version"),
                "d8":run(a.java,"-cp",a.d8,"com.android.tools.r8.D8","--version"),
                "aapt2":run(a.aapt2,"version"),"tool_sha256":tools,"variants":{}}
        for variant,unsigned in first.items():
            raw=unsigned.read_bytes()
            require(raw==repeat[variant].read_bytes(),"unsigned APK is not reproducible")
            if a.compare:
                require(raw==(a.compare/unsigned.name).read_bytes(),"reference unsigned differs")
            xml,arsc=oracle(a,unsigned,variant)
            signed=work/f"portable-view-{variant}-v2.apk"
            run(*sig,"sign",key,unsigned,signed)
            raw_signed=signed.read_bytes()
            verified=run(*sig,"verify",signed)
            digest=SIG["check_v2_block"](raw_signed)["signer_cert_der_sha256"]
            require(verified==f"v2-only rsa2048 cert_sha256={digest} warnings=0"
                    and members(signed)==files[variant] and oracle(a,signed,variant)==(xml,arsc),
                    f"signed payload or independent verifier mismatch {variant}")
            outputs[unsigned.name],outputs[signed.name]=raw,raw_signed
            outputs.update({f"{variant}-classes-dex.txt": listings[variant].encode(),
                            f"{variant}-xmltree.txt":xml.encode(),
                            f"{variant}-resources.txt":arsc.encode()})
            report["variants"][variant]={"guest_text":EXPECTED.get(variant),
                "apk_sha256":{unsigned.name:sha(raw),signed.name:sha(raw_signed)},
                "payload_sha256":{k:sha(v) for k,v in files[variant].items()},
                "reference_apksig_checked_api":[24,27],"reference_apksig":verified}
        outputs["provenance.json"]=(json.dumps(report,indent=2,ensure_ascii=False)+"\n").encode()
        for n,blob in outputs.items():
            p=a.out/n
            require(not p.exists() or p.read_bytes()==blob,f"will not replace {p.name}")
        for n,blob in outputs.items():
            (a.out/n).write_bytes(blob)
        print(json.dumps(report,indent=2,ensure_ascii=True))


if __name__=="__main__":
    main()
