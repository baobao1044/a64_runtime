"""Independently decode signed-click AXML, private fields, listener interface and D8 methods."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import zipfile

from androguard.core.bytecodes.apk import APK
from androguard.core.bytecodes.dvm import DalvikVMFormat


ROOT = Path(__file__).resolve().parent
PKG = "com.example.clickfixture"
ACT = "Lcom/example/clickfixture/MainActivity;"
BUTTON = "Landroid/widget/Button;"
LISTENER = "Landroid/view/View$OnClickListener;"
NS = "{http://schemas.android.com/apk/res/android}"


def check(ok, why):
    if not ok:
        raise ValueError(why)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def body(m, signature, sizes):
    code = m.get_code()
    check(m.get_descriptor() == signature and m.get_access_flags() == 1 and
          (code.get_registers_size(), code.get_ins_size(), code.get_outs_size(), code.get_insns_size()) == sizes,
          "unexpected D8 body/registers")
    return [(i.get_name(), i.get_output()) for i in m.get_instructions()]


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--runtime", type=Path, help="also resolve launcher with Rust apk-manifest; does not run an app")
    args = ap.parse_args()
    path = ROOT / "signed-click.apk"
    info = json.loads((ROOT / "provenance.json").read_text(encoding="utf-8-sig"))["archives"][path.name]
    check(sha(path.read_bytes()) == info["apk_sha256"], "APK hash mismatch")
    with zipfile.ZipFile(path) as apk:
        check(apk.namelist() == ["AndroidManifest.xml", "classes.dex"] and apk.testzip() is None,
              "unexpected APK contents")
        members = {name: apk.read(name) for name in apk.namelist()}
    check({n: sha(b) for n, b in members.items()} == info["payload_sha256"] and
          members["classes.dex"] == (ROOT / "classes.dex").read_bytes(), "APK payload mismatch")
    app = APK(str(path))
    manifest = app.get_android_manifest_xml()
    [act] = manifest.findall("./application/activity")
    [intent] = act.findall("intent-filter")
    sdk = manifest.find("uses-sdk")
    check(manifest.get("package") == PKG and int(manifest.get(NS + "versionCode"), 0) == 42 and
          sdk.get(NS + "minSdkVersion") == "24" and sdk.get(NS + "targetSdkVersion") == "28" and
          act.get(NS + "name") == ".MainActivity" and act.get(NS + "exported") == "true" and
          intent.find("action").get(NS + "name") == "android.intent.action.MAIN" and
          intent.find("category").get(NS + "name") == "android.intent.category.LAUNCHER" and
          not app.get_permissions(), "unexpected manifest")
    [cls] = DalvikVMFormat(members["classes.dex"]).get_classes()
    check(cls.get_name() == ACT and cls.get_superclassname() == "Landroid/app/Activity;" and
          cls.get_interfaces() == [LISTENER] and cls.get_access_flags() == 0x11, "unexpected class/interface")
    check([(f.get_field_idx(), f.get_name(), f.get_descriptor(), f.get_access_flags()) for f in cls.get_fields()]
          == [(0, "button", BUTTON, 2), (1, "count", "I", 2)], "expected only two private instance fields")
    methods = {m.get_name(): m for m in cls.get_methods()}
    check(set(methods) == {"<init>", "onCreate", "onClick"}, "unexpected guest methods or class initializer")
    check(body(methods["onCreate"], "(Landroid/os/Bundle;)V", (3, 2, 2, 22)) == [
        ("invoke-super", "v1, v2, Landroid/app/Activity;->onCreate(Landroid/os/Bundle;)V"),
        ("new-instance", f"v2, {BUTTON}"),
        ("invoke-direct", f"v2, v1, {BUTTON}-><init>(Landroid/content/Context;)V"),
        ("iput-object", f"v2, v1, {ACT}->button {BUTTON}"),
        ("const-string", "v0, '0'"),
        ("invoke-virtual", f"v2, v0, {BUTTON}->setText(Ljava/lang/CharSequence;)V"),
        ("invoke-virtual", f"v2, v1, {BUTTON}->setOnClickListener({LISTENER})V"),
        ("invoke-virtual", f"v1, v2, {ACT}->setContentView(Landroid/view/View;)V"),
        ("return-void", "")], "onCreate event setup mismatch")
    check(body(methods["onClick"], "(Landroid/view/View;)V", (3, 2, 2, 19)) == [
        ("iget-object", f"v0, v1, {ACT}->button {BUTTON}"),
        ("if-eq", "v2, v0, +3"), ("return-void", ""),
        ("iget", f"v2, v1, {ACT}->count I"), ("add-int/lit8", "v2, v2, 1"),
        ("iput", f"v2, v1, {ACT}->count I"),
        ("invoke-static", "v2, Ljava/lang/Integer;->toString(I)Ljava/lang/String;"),
        ("move-result-object", "v2"),
        ("invoke-virtual", f"v0, v2, {BUTTON}->setText(Ljava/lang/CharSequence;)V"),
        ("return-void", "")], "onClick D8 value/identity guard mismatch")
    if args.runtime:
        out = subprocess.check_output([str(args.runtime.resolve()), "apk-manifest", str(path)], text=True)
        check(f"package={PKG}, launcher={PKG}.MainActivity" in out, "Rust launcher mismatch")
    print("PASS: exported launcher, genuine D8 Button registration and identity-guarded counter update")


if __name__ == "__main__":
    main()
