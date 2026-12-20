import hashlib, json, os, pathlib, runpy, subprocess, tempfile, zipfile
D=pathlib.Path.cwd()
ROOT=pathlib.Path(r"D:\New Project")
PS=runpy.run_path(str(ROOT/"fixtures/private_service/build_fixture.py"))
UI=PS["UI"]
JDK=pathlib.Path.home()/".gradle/jdks/eclipse_adoptium-25-amd64-windows.2/bin"
TMP=pathlib.Path(os.environ["TEMP"])
TOOLS={
 "aapt2":(TMP/"dot-arsc-tools-rdbjtck6/aapt2.exe","6bd8298aeca3597acdfa1cb971c013a53f6015746e25041d5e8b1c58f0cb21ff"),
 "android":(TMP/"dot-arsc-tools-rdbjtck6/android.jar","6cea1df3efb77103ac3e2beb9bf4718964b0e0869ab16d39d29d5cbae1c147ad"),
 "d8":(TMP/"baobao-emu-google-r8-8.3.37/r8lib.jar","59753e70a74f918389cc87f1b7d66b5c0862932559167425708ded159e3de439"),
 "sig":(TMP/"baobao-owned-apksig-891c4d2c3f68476c88e18392b3a37c48/apksig-8.3.2.jar","468ee1852fa12461c6629608fe47be70e50f60be7c4744bb7f62ca48e85c0a6c"),
}
def sha(p):
 return hashlib.sha256(p.read_bytes()).hexdigest()
for tool,pin in TOOLS.values():
 if tool.resolve(strict=True)!=tool or sha(tool)!=pin: raise RuntimeError("cached tool pin mismatch")
for exe,pin in {"java.exe":"f961fb8db73c7c546821bc6d30fdaa8ce2458da460a5e75e2c39189cd107e6ba","javac.exe":"02160baa324a6a778e01962f14c748155c3172c37821df201bb201df110985c0"}.items():
 if sha(JDK/exe)!=pin: raise RuntimeError("JDK pin mismatch")
ENV=dict(os.environ)
for k in ["JAVA_TOOL_OPTIONS","JDK_JAVA_OPTIONS","_JAVA_OPTIONS","CLASSPATH","JDK_JAVAC_OPTIONS"]:
 ENV.pop(k,None)
def run(*args):
 p=subprocess.run([str(x) for x in args],cwd=D,stdout=subprocess.PIPE,stderr=subprocess.PIPE,stdin=subprocess.DEVNULL,timeout=25,env=ENV,creationflags=subprocess.CREATE_NO_WINDOW)
 if p.returncode: raise RuntimeError(p.stderr.decode("utf-8",errors="replace"))
 return p.stdout.decode("utf-8").strip()

java=JDK/"java.exe"
javac=JDK/"javac.exe"
def build(folder):
 (folder/"cls").mkdir(parents=True)
 (folder/"dex").mkdir()
 manifest=D/"AndroidManifest.xml"
 android=TOOLS["android"][0]
 linked=folder/"linked.apk"
 run(TOOLS["aapt2"][0],"link","-o",linked,"-I",android,"--manifest",manifest)
 run(javac,"--release","8","-Xlint:-options","-proc:none","-g:none","-encoding","UTF-8","-cp",android,"-d",folder/"cls",D/"Beacon.java")
 files=sorted((folder/"cls").rglob("*.class"))
 assert len(files)==4
 run(java,"-cp",TOOLS["d8"][0],"com.android.tools.r8.D8","--release","--min-api","21","--lib",android,"--output",folder/"dex",*files)
 with zipfile.ZipFile(linked) as z:
  assert set(z.namelist())=={"AndroidManifest.xml","resources.arsc"}
  parts=z.read("AndroidManifest.xml"),(folder/"dex/classes.dex").read_bytes(),z.read("resources.arsc")
 out=folder/"probe.apk"
 UI["pack"](out,parts)
 return out,parts

with tempfile.TemporaryDirectory(dir=D,prefix="build-") as temp:
 work=pathlib.Path(temp)
 assert work.resolve(strict=True).parent==D
 unsigned,payload=build(work/"one")
 repeat,_=build(work/"two")
 assert unsigned.read_bytes()==repeat.read_bytes()
 sig=TOOLS["sig"][0]
 run(javac,"--release","8","-Xlint:-options","-proc:none","-cp",sig,"-d",work,UI["SIG_ROOT"]/"ApksigFixture.java")
 key=work/"local-fixture-only.p12"
 run(JDK/"keytool.exe","-genkeypair","-keyalg","RSA","-keysize","2048","-sigalg","SHA256withRSA","-storetype","PKCS12","-storepass","fixture-only","-keypass","fixture-only","-dname","CN=Independent Owned Lifecycle Fixture","-validity","365","-alias","fixture","-keystore",key,"-noprompt")
 sign=(java,"-cp",str(work)+os.pathsep+str(sig),"ApksigFixture")
 signed=D/"probe-v2.apk"
 assert not signed.exists()
 run(*sign,"sign",key,unsigned,signed)
 verified=run(*sign,"verify",signed)
 assert verified.startswith("v2-only rsa2048 cert_sha256=") and verified.endswith("warnings=0")
 with zipfile.ZipFile(signed) as z:
  assert tuple(z.read(name) for name in ("AndroidManifest.xml","classes.dex","resources.arsc"))==payload
 (D/"probe.apk").write_bytes(unsigned.read_bytes())
 (D/"classes.dex").write_bytes(payload[1])
 (D/"fixture.json").write_text(json.dumps({"verification":verified,"signed_sha256":sha(signed),"unsigned_sha256":sha(D/"probe.apk"),"dex_sha256":sha(D/"classes.dex"),"source_sha256":sha(D/"Beacon.java"),"binary_manifest_sha256":hashlib.sha256(payload[0]).hexdigest()},indent=2)+"\n")
 print(sha(signed))
