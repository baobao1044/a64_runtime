"""Verify archive reproducibility; optionally decode independently with Androguard 3.3.5."""
import argparse
import hashlib
from io import BytesIO
from pathlib import Path
import struct
import zipfile
import zlib
from build_fixture import build

PATH = Path(__file__).with_name("textview.apk")
SHA256 = "b2ca9eb1d940affa3c8986c191e3ab058f766650c80584c1a5266d3481548636"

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
    assert apk.get_package() == root.get("package") == "com.example.textview"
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
    assert resolved == "com.example.textview.MainActivity"
    vm = DalvikVMFormat(apk.get_dex())
    [c] = vm.get_classes()
    assert c.get_name() == "L"+resolved.replace(".","/")+";"
    assert c.get_superclassname() == "Landroid/app/Activity;"
    methods = {m.get_name():m for m in c.get_methods()}
    assert set(methods) == {"<init>","onCreate"}
    def decoded(name):
        return [(i.get_name(), i.get_output()) for i in methods[name].get_instructions()]
    constructor = methods["<init>"]
    create = methods["onCreate"]
    assert constructor.get_descriptor() == "()V" and constructor.get_access_flags() == 0x10001
    assert decoded("<init>") == [
        ("invoke-direct", "v0, Landroid/app/Activity;-><init>()V"), ("return-void","")]
    assert create.get_descriptor() == "(Landroid/os/Bundle;)V" and create.get_access_flags() == 4
    code = create.get_code()
    assert (code.get_registers_size(), code.get_ins_size(), code.get_outs_size()) == (4,2,2)
    assert decoded("onCreate") == [
        ("invoke-super", "v2, v3, Landroid/app/Activity;->onCreate(Landroid/os/Bundle;)V"),
        ("new-instance", "v0, Landroid/widget/TextView;"),
        ("invoke-direct", "v0, v2, Landroid/widget/TextView;-><init>(Landroid/content/Context;)V"),
        ("const-string", "v1, 'Hello from APK'"),
        ("invoke-virtual", "v0, v1, Landroid/widget/TextView;->setText(Ljava/lang/CharSequence;)V"),
        ("invoke-virtual", "v2, v0, Landroid/app/Activity;->setContentView(Landroid/view/View;)V"),
        ("return-void","")]
    assert apk.get_permissions() == []
    print("PASS independent AXML: exported .MainActivity, MAIN + LAUNCHER, SDK 21/28, no permissions")
    print("PASS independent DEX: Activity subclass, both signatures and all nine instructions/registers")

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--androguard",action="store_true")
    verify(ap.parse_args().androguard)

