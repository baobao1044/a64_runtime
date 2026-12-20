"""Inspect the real D8 archive using separately provided Androguard 3.3.5."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import xml.etree.ElementTree as ET

from androguard.core.bytecodes.apk import APK
from androguard.core.bytecodes.dvm import DalvikVMFormat


ROOT = Path(__file__).resolve().parent
PACKAGE = "com.example.d8launcher"
ACTIVITY = f"{PACKAGE}.MainActivity"
CLASS = "L" + ACTIVITY.replace(".", "/") + ";"
NS = "{http://schemas.android.com/apk/res/android}"


def check(condition, reason):
    if not condition:
        raise ValueError(reason)


def verify(path, digest, expected):
    check(hashlib.sha256(path.read_bytes()).hexdigest() == digest, "different APK hash")
    apk = APK(str(path))
    root = apk.get_android_manifest_xml()
    check(root.get("package") == PACKAGE and not apk.get_permissions(), "unexpected package")
    sdk = root.find("uses-sdk")
    check((sdk.get(NS + "minSdkVersion"), sdk.get(NS + "targetSdkVersion")) == ("21", "28"),
          "unexpected SDK attributes")
    [activity] = root.findall("./application/activity")
    check((activity.get(NS + "name"), activity.get(NS + "exported")) == (".MainActivity", "true"),
          "unexpected launcher attributes")
    [intent] = activity.findall("intent-filter")
    check(intent.find("action").get(NS + "name") == "android.intent.action.MAIN"
          and intent.find("category").get(NS + "name") == "android.intent.category.LAUNCHER",
          "missing MAIN/LAUNCHER")
    [main] = DalvikVMFormat(apk.get_dex()).get_classes()
    check(main.get_name() == CLASS and main.get_superclassname() == "Landroid/app/Activity;"
          and main.get_access_flags() == 1, "APK must contain only the public Activity subclass")
    methods = {m.get_name(): m for m in main.get_methods()}
    check(set(methods) == {"<init>", "onCreate"}, "unexpected app methods")

    def insns(method, proto, flags, sizes):
        code = method.get_code()
        check((method.get_descriptor(), method.get_access_flags()) == (proto, flags),
              "unexpected method declaration")
        check((code.get_registers_size(), code.get_ins_size(), code.get_outs_size(),
               code.get_insns_size()) == sizes, "unexpected register allocation or code size")
        return [(i.get_name(), i.get_output()) for i in method.get_instructions()]

    check(insns(methods["<init>"], "()V", 0x10001, (1, 1, 1, 4)) == [
        ("invoke-direct", "v0, Landroid/app/Activity;-><init>()V"),
        ("return-void", ""),
    ], "unexpected constructor")
    body = insns(methods["onCreate"], "(Landroid/os/Bundle;)V", 1, (3, 2, 2, 17))
    check(body == [
        ("invoke-super", "v1, v2, Landroid/app/Activity;->onCreate(Landroid/os/Bundle;)V"),
        ("new-instance", "v2, Landroid/widget/TextView;"),
        ("invoke-direct", "v2, v1, Landroid/widget/TextView;-><init>(Landroid/content/Context;)V"),
        ("const-string", f"v0, '{expected}'"),
        ("invoke-virtual", "v2, v0, Landroid/widget/TextView;->setText(Ljava/lang/CharSequence;)V"),
        ("invoke-virtual", f"v1, v2, {CLASS}->setContentView(Landroid/view/View;)V"),
        ("return-void", ""),
    ], "unexpected onCreate instructions")
    print(f"{path.name}: independently verified exported {ACTIVITY}, exact D8 instructions, {expected!r}")


def verify_runtime(runtime, apk, expected):
    with tempfile.TemporaryDirectory(prefix="d8-launcher-svg-") as td:
        output = Path(td) / "frame.svg"
        subprocess.run([str(runtime), "apk-preview", str(apk), str(output)], check=True)
        frame = ET.parse(output)
        labels = frame.findall(".//{http://www.w3.org/2000/svg}text")
        check(any(label.text == expected for label in labels), "Rust viewport omitted D8 guest text")
        print(f"{apk.name}: verified expected guest text in Rust-generated SVG")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--runtime", type=Path, help="also test Rust runtime executable and its saved SVG")
    args = ap.parse_args()
    manifest = json.loads((ROOT / "provenance.json").read_text(encoding="utf-8-sig"))
    for name, record in manifest["archives"].items():
        verify(ROOT / name, record["apk_sha256"], record["jvm_oracle"])
        if args.runtime:
            verify_runtime(args.runtime.resolve(), ROOT / name, record["jvm_oracle"])
