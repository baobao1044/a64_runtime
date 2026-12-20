"""Build the owned SDK Button positive and negative APKs using cached tools."""
import argparse
import json
import os
from pathlib import Path
import runpy
import tempfile

ROOT=Path(__file__).resolve().parent
PS=runpy.run_path(str(ROOT.parent/"private_service"/"build_fixture.py"))
UI,SIG,ARSC=(PS[k] for k in ("UI","SIG","ARSC"))
run,pin,sha,require,members=(PS[k] for k in ("run","pin","sha","require","members"))
VARIANTS={
    "taps":None,
    "no-listener":"        button.setOnClickListener(this);\n",
    "detached":"        setContentView(button);\n",
}
TEXTS=("0 · Chờ <tap>&","1 · Chạm ☀ <one>&","2 · Xong ☂ <two>&")
MANIFEST="AndroidManifest.xml"
PACKAGE="com.example.portablebutton"


def build(a,work):
    work.mkdir()
    linked=work/"linked.apk"
    run(a.aapt2,"link","-o",linked,"-I",a.android_jar,"--manifest",ROOT/MANIFEST)
    p=members(linked)
    require(set(p)=={MANIFEST,"resources.arsc"},"unexpected AAPT2 members")
    original=(ROOT/"src"/"TapScreen.java").read_text(encoding="utf-8-sig")
    records={}
    for n,omit in VARIANTS.items():
        area=work/n
        area.mkdir()
        classes,out=(area/x for x in ("classes","dex"))
        for d in (classes,out):
            d.mkdir()
        if omit:
            require(original.count(omit)==1,"control must omit exactly one call")
        java=area/"TapScreen.java"
        java.write_text(original.replace(omit,"") if omit else original,encoding="utf-8")
        run(a.javac,"--release",8,"-g:none","-encoding","UTF-8","-cp",a.android_jar,"-d",classes,java)
        program,=classes.rglob("*.class")
        require(program.name=="TapScreen.class","unexpected compiler inventory")
        run(a.java,"-cp",a.d8,"com.android.tools.r8.D8","--release","--min-api",21,
            "--lib",a.android_jar,"--output",out,program)
        unsigned=area/f"portable-button-{n}.apk"
        UI["pack"](unsigned,(p[MANIFEST],(out/"classes.dex").read_bytes(),p["resources.arsc"]))
        records[n]=(unsigned,classes)
    return records


def manifest(a,apk):
    dump=run(a.aapt2,"dump","xmltree","--file",MANIFEST,apk)
    require(f'A: package="{PACKAGE}"' in dump
            and dump.count("E: activity ")==1
            and all(x in dump for x in ('android:name(0x01010003)=".TapScreen"',
                                       "exported(0x01010010)=true",
                                       "android.intent.action.MAIN","android.intent.category.LAUNCHER",
                                       "Button manifest decoy"))
            and not any("E: "+x in dump for x in ("uses-permission","service","receiver","provider")),
            "manifest launcher, decoy or membership mismatch")
    require(all(text not in dump for text in TEXTS),"guest text leaked into manifest")
    return dump+"\n"


def main():
    c=argparse.ArgumentParser(description=__doc__)
    for n in ("jdk","d8","aapt2","android-jar","apksig","out","compare"):
        c.add_argument("--"+n,type=lambda p:Path(p).resolve(),required=n!="compare")
    a=c.parse_args()
    require(a.out.is_dir(),"--out must exist")
    for k in ("java","javac","keytool"):
        setattr(a,k,a.jdk/f"bin/{k}.exe")
    pins={"d8":UI["D8_SHA"],"aapt2":ARSC["AAPT2_SHA"],"android_jar":ARSC["ANDROID_JAR_SHA"],
          "apksig":SIG["JAR_SHA256"]}
    for key,digest in pins.items():
        pin(getattr(a,key),digest)
    inspect=runpy.run_path(str(ROOT/"inspect_dex.py"))["inspect"]
    with tempfile.TemporaryDirectory(prefix="portable-button-",dir=a.out) as td:
        work=Path(td)
        first=build(a,work/"one")
        second=build(a,work/"two")
        parts={n:members(v[0]) for n,v in first.items()}
        require(len({p["classes.dex"] for p in parts.values()})==len(VARIANTS)
                and len({p[MANIFEST] for p in parts.values()})==1
                and len({p["resources.arsc"] for p in parts.values()})==1,
                "controls must vary only the program payload")
        signer_dir=work/"signer"
        signer_dir.mkdir()
        run(a.javac,"--release",8,"-g:none","-cp",a.apksig,"-d",signer_dir,UI["SIG_ROOT"]/"ApksigFixture.java")
        sig=[a.java,"-cp",f"{signer_dir}{os.pathsep}{a.apksig}","ApksigFixture"]
        key=work/"fixture-only.p12"
        run(a.keytool,"-genkeypair","-keyalg","RSA","-keysize",2048,"-sigalg","SHA256withRSA",
            "-storetype","PKCS12","-storepass","fixture-only","-keypass","fixture-only",
            "-dname","CN=Owned Portable Button Fixtures","-validity",365,"-alias","fixture",
            "-keystore",key,"-noprompt")
        report={"scope":"Compiled APK and test-only OpenJDK oracle; no Android execution",
               "javac":run(a.javac,"-version"),
               "d8":run(a.java,"-cp",a.d8,"com.android.tools.r8.D8","--version"),
               "aapt2":run(a.aapt2,"version"),"tool_sha256":pins,
               "guest_texts":TEXTS,"variants":{}}
        outputs={}
        oracle=[]
        xml=manifest(a,first["taps"][0])
        for n,(unsigned,classes) in first.items():
            require(unsigned.read_bytes()==second[n][0].read_bytes(),"unsigned APK changed")
            if a.compare:
                require(unsigned.read_bytes()==(a.compare/unsigned.name).read_bytes(),
                        "reference unsigned archive changed")
            asm=inspect(parts[n]["classes.dex"])
            for x in ("implements Landroid/view/View$OnClickListener;",
                      "->onClick(Landroid/view/View;)V",
                      "Landroid/widget/Button;-><init>(Landroid/content/Context;)V",
                      "Landroid/widget/Button;->setText(Ljava/lang/CharSequence;)V",
                      "Landroid/app/Activity;->onCreate(Landroid/os/Bundle;)V"):
                require(x in asm,f"unexpected DEX references {n}: {x}")
            require(("->setOnClickListener(Landroid/view/View$OnClickListener;)V" in asm)==(n!="no-listener")
                    and ("->setContentView(Landroid/view/View;)V" in asm)==(n!="detached")
                    and all(json.dumps(label,ensure_ascii=False) in asm for label in TEXTS),
                    f"compiled text/lifecycle profile mismatch: {n}")
            sample=work/f"oracle-{n}"
            sample.mkdir()
            run(a.javac,"--release",8,"-g:none","-encoding","UTF-8","-cp",classes,"-d",sample,
                *sorted((ROOT/"oracle").rglob("*.java")))
            oracle.append(run(a.java,"-cp",f"{sample}{os.pathsep}{classes}","VerifyButtons",n))
            signed=work/f"portable-button-{n}-v2.apk"
            run(*sig,"sign",key,unsigned,signed)
            observed=run(*sig,"verify",signed)
            cert=SIG["check_v2_block"](signed.read_bytes())["signer_cert_der_sha256"]
            require(observed==f"v2-only rsa2048 cert_sha256={cert} warnings=0"
                    and members(signed)==parts[n] and manifest(a,signed)==manifest(a,unsigned)==xml,
                    "signed payload or independent verifier mismatch")
            outputs[unsigned.name],outputs[signed.name]=unsigned.read_bytes(),signed.read_bytes()
            outputs[f"{n}-classes-dex.txt"]=asm.encode()
            report["variants"][n]={"apk_sha256":{p.name:sha(p.read_bytes()) for p in (unsigned,signed)},
                                    "payload_sha256":{name:sha(data) for name,data in parts[n].items()},
                                    "reference_apksig_checked_api":[24,27],
                                    "reference_apksig":observed}
        outputs["dump-xmltree.txt"]=xml.encode()
        outputs["jvm-oracle.txt"]=("OpenJDK test-only Android stubs (not an Android OS)\n"+"\n".join(oracle)+"\n").encode()
        outputs["provenance.json"]=(json.dumps(report,indent=2,ensure_ascii=False)+"\n").encode()
        for n,payload in outputs.items():
            target=a.out/n
            require(not target.exists() or target.read_bytes()==payload,f"will not replace {target.name}")
        for n,payload in outputs.items():
            (a.out/n).write_bytes(payload)
        print(json.dumps(report,indent=2,ensure_ascii=True))


if __name__=="__main__":
    main()
