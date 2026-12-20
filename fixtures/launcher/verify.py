"""Verify archive reproducibility; optionally decode independently with Androguard 3.3.5."""
import argparse
import hashlib
from io import BytesIO
from pathlib import Path
import struct
import zipfile
import zlib
from build_fixture import build

PATH = Path(__file__).with_name("launcher.apk")
SHA256 = "e8e0dcc40a6d306e0b986d3af67c3e04097df7beea7538480c9fa5aa8703a690"

def verify(external=False):
    archived = PATH.read_bytes()
    regen = BytesIO()
    build(regen)
    assert regen.getvalue() == archived
    assert hashlib.sha256(archived).hexdigest() == SHA256
    with zipfile.ZipFile(BytesIO(archived)) as z:
        assert z.testzip() is None
        assert z.namelist() == ["AndroidManifest.xml","classes.dex"]
        assert all(i.compress_type == zipfile.ZIP_STORED for i in z.infolist())
        dex = z.read("classes.dex")
    assert dex[:8] == b"dex\n035\0"
    assert hashlib.sha1(dex[32:]).digest() == dex[12:32]
    assert struct.unpack_from("<I",dex,8)[0] == (zlib.adler32(dex[12:]) & 0xffffffff)
    print("PASS deterministic bytes, pinned SHA-256, ZIP CRCs, DEX header integrity")
    if not external: return
    from androguard.core.bytecodes.apk import APK
    from androguard.core.bytecodes.dvm import DalvikVMFormat
    apk = APK(str(PATH))
    root = apk.get_android_manifest_xml()
    an = "{http://schemas.android.com/apk/res/android}"
    ns = {"a":an[1:-1]}
    assert apk.get_package() == root.get("package") == "com.example.launch"
    assert root.nsmap.get("android") == ns["a"]
    assert root.find("uses-sdk").get(an+"minSdkVersion") == "21"
    assert root.find("uses-sdk").get(an+"targetSdkVersion") == "28"
    [act] = root.xpath("./application/activity[@a:exported='true']", namespaces=ns)
    raw = act.get(an+"name")
    assert raw == ".MainActivity" and apk.get_main_activities() == {raw}
    [f] = act.findall("intent-filter")
    assert [i.get(an+"name") for i in f.findall("action")] == ["android.intent.action.MAIN"]
    assert [i.get(an+"name") for i in f.findall("category")] == ["android.intent.category.LAUNCHER"]
    resolved = root.get("package")+raw
    assert resolved == "com.example.launch.MainActivity"
    [c] = DalvikVMFormat(apk.get_dex()).get_classes()
    assert c.get_name() == "L"+resolved.replace(".","/")+";"
    assert c.get_superclassname() == "Landroid/app/Activity;"
    methods = {m.get_name():m for m in c.get_methods()}
    assert set(methods) == {"<init>","onCreate"}
    expected = {
        "<init>":("()V",0x10001,"invoke-direct","v0, Landroid/app/Activity;-><init>()V"),
        "onCreate":("(Landroid/os/Bundle;)V",4,"invoke-super","v0, v1, Landroid/app/Activity;->onCreate(Landroid/os/Bundle;)V"),
    }
    for name,(desc,flags,invoke,output) in expected.items():
        m = methods[name]
        assert m.get_descriptor() == desc and m.get_access_flags() == flags
        assert [(i.get_name(),i.get_output()) for i in m.get_instructions()] == [(invoke,output),("return-void","")]
    print("PASS independent binary AXML: com.example.launch/.MainActivity exported=true MAIN+LAUNCHER")
    print("PASS independent DEX: MainActivity extends Activity, constructor and onCreate(Bundle) call framework then return")

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--androguard",action="store_true")
    verify(ap.parse_args().androguard)

