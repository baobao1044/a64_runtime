"""Verify archive reproducibility; optionally decode independently with Androguard 3.3.5."""
import argparse
import hashlib
from io import BytesIO
from pathlib import Path
import struct
import zipfile
import zlib
from build_fixture import build

PATH = Path(__file__).with_name("preferences.apk")
SHA256 = "2284bace661ec440b52be7e6162e6727bc79027a5fde27a6b10aade1bb67663c"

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
    assert apk.get_package() == root.get("package") == "com.example.preferences"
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
    assert resolved == "com.example.preferences.MainActivity"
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
    assert (code.get_registers_size(), code.get_ins_size(), code.get_outs_size()) == (9,2,3)
    # Compare class, signature, dispatch kind, register order and result kind for each call.
    act = "Landroid/app/Activity;->"
    prefs = "Landroid/content/SharedPreferences;"
    editor = "Landroid/content/SharedPreferences$Editor;"
    tv = "Landroid/widget/TextView;->"
    string = "Ljava/lang/String;"
    assert decoded("onCreate") == [
        ("invoke-super", "v7, v8, "+act+"onCreate(Landroid/os/Bundle;)V"),
        ("const-string", "v0, 'counter'"),
        ("const/4", "v1, 0"),
        ("invoke-virtual", "v7, v0, v1, "+act+"getSharedPreferences("+string+" I)"+prefs),
        ("move-result-object", "v2"),
        ("const-string", "v0, 'launches'"),
        ("invoke-interface", "v2, v0, v1, "+prefs+"->getInt("+string+" I)I"),
        ("move-result", "v3"),
        ("add-int/lit8", "v3, v3, 1"),
        ("invoke-interface", "v2, "+prefs+"->edit()"+editor),
        ("move-result-object", "v4"),
        ("invoke-interface", "v4, v0, v3, "+editor+"->putInt("+string+" I)"+editor),
        ("move-result-object", "v4"),
        ("invoke-interface", "v4, "+editor+"->commit()Z"),
        ("move-result", "v5"),
        ("invoke-static", "v3, Ljava/lang/Integer;->toString(I)"+string),
        ("move-result-object", "v0"),
        ("new-instance", "v6, Landroid/widget/TextView;"),
        ("invoke-direct", "v6, v7, "+tv+"<init>(Landroid/content/Context;)V"),
        ("invoke-virtual", "v6, v0, "+tv+"setText(Ljava/lang/CharSequence;)V"),
        ("invoke-virtual", "v7, v6, "+act+"setContentView(Landroid/view/View;)V"),
        ("return-void","")]
    assert apk.get_permissions() == []
    assert not any(name.upper().startswith("META-INF/") for name in apk.get_files())
    print("PASS independent AXML: exported .MainActivity, launcher, SDK 21/28, permission-free")
    print("PASS independent DEX: exact 24 instructions (2 constructor + 22 onCreate) and registers")

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--androguard",action="store_true")
    verify(ap.parse_args().androguard)

