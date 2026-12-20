"""Independently decode the signed launcher fixture and unmodified D8 instruction streams."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import zipfile

from androguard.core.bytecodes.apk import APK
from androguard.core.bytecodes.dvm import DalvikVMFormat


ROOT = Path(__file__).resolve().parent
NAMES = ("ui-jni-42.apk", "ui-jni-99.apk")
PKG = "com.example.nativefixture"
ACT = "Lcom/example/nativefixture/MainActivity;"
SMOKE = "Lcom/example/nativefixture/Smoke;"
NS = "{http://schemas.android.com/apk/res/android}"
PROVIDER = "lib/arm64-v8a/libprovider.so"


def require(condition, why):
    if not condition:
        raise ValueError(why)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def body(m, sig, flags, sizes):
    code = m.get_code()
    require(m.get_descriptor() == sig and m.get_access_flags() == flags and
            (code.get_registers_size(), code.get_ins_size(), code.get_outs_size(), code.get_insns_size()) == sizes,
            "wrong declaration or code frame")
    return [(i.get_name(), i.get_output()) for i in m.get_instructions()]


def inspect(path, record, expected_dex, runtime):
    require(sha(path.read_bytes()) == record["apk_sha256"], "fixture archive hash mismatch")
    apk = APK(str(path))
    parsed = apk.get_android_manifest_xml()
    [act] = parsed.findall("./application/activity")
    [intent] = act.findall("intent-filter")
    sdk = parsed.find("uses-sdk")
    require(parsed.get("package") == PKG and int(parsed.get(NS + "versionCode"), 0) == 42 and
            sdk.get(NS + "minSdkVersion") == "24" and sdk.get(NS + "targetSdkVersion") == "28"
            and act.get(NS + "name") == ".MainActivity" and act.get(NS + "exported") == "true" and
            intent.find("action").get(NS + "name") == "android.intent.action.MAIN" and
            intent.find("category").get(NS + "name") == "android.intent.category.LAUNCHER" and
            not apk.get_permissions(), "unexpected launcher/system declarations")
    with zipfile.ZipFile(path, "r") as z:
        contents = {name: z.read(name) for name in z.namelist()}
    require({n: sha(b) for n, b in contents.items()} == record["payload_sha256"] and
            contents["classes.dex"] == expected_dex, "APK payload/standalone DEX mismatch")
    classes = {c.get_name(): c for c in DalvikVMFormat(expected_dex).get_classes()}
    require(set(classes) == {ACT, SMOKE} and classes[ACT].get_superclassname() == "Landroid/app/Activity;",
            "expected exactly Activity and Smoke, no bundled platform stubs")
    am = {m.get_name(): m for m in classes[ACT].get_methods()}
    sm = {m.get_name(): m for m in classes[SMOKE].get_methods()}
    require(set(am) == {"<init>", "onCreate"} and set(sm) == {"<init>", "answer", "nativeAnswer"},
            "unexpected classes or class initializer")
    require(body(am["<init>"], "()V", 0x10001, (1, 1, 1, 4)) == [
        ("invoke-direct", "v0, Landroid/app/Activity;-><init>()V"), ("return-void", "")], "wrong Activity constructor")
    require(body(am["onCreate"], "(Landroid/os/Bundle;)V", 1, (3, 2, 2, 23)) == [
        ("invoke-super", "v1, v2, Landroid/app/Activity;->onCreate(Landroid/os/Bundle;)V"),
        ("new-instance", "v2, Landroid/widget/TextView;"),
        ("invoke-direct", "v2, v1, Landroid/widget/TextView;-><init>(Landroid/content/Context;)V"),
        ("invoke-static", f"{SMOKE}->answer()I"),
        ("move-result", "v0"),
        ("invoke-static", "v0, Ljava/lang/Integer;->toString(I)Ljava/lang/String;"),
        ("move-result-object", "v0"),
        ("invoke-virtual", "v2, v0, Landroid/widget/TextView;->setText(Ljava/lang/CharSequence;)V"),
        ("invoke-virtual", f"v1, v2, {ACT}->setContentView(Landroid/view/View;)V"),
        ("return-void", "")], "wrong D8 text/dispatch chain")
    require(body(sm["answer"], "()I", 9, (1, 0, 1, 7)) == [
        ("const/16", "v0, 37"), ("invoke-static", f"v0, {SMOKE}->nativeAnswer(I)I"),
        ("move-result", "v0"), ("return", "v0")], "wrong JNI static call")
    native = sm["nativeAnswer"]
    require((native.get_descriptor(), native.get_access_flags(), native.get_code_off()) == ("(I)I", 0x10A, 0),
            "unexpected native declaration")
    if runtime:
        output = subprocess.check_output([str(runtime.resolve()), "apk-manifest", str(path)], text=True)
        require(f"package={PKG}, launcher={PKG}.MainActivity" in output, "Rust did not resolve launcher")
    print(f"{path.name}: genuine D8 onCreate -> Smoke.answer -> JNI, then Integer.toString -> TextView")
    return contents


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--runtime", type=Path, help="also verify launcher resolution using Rust apk-manifest")
    args = ap.parse_args()
    records = json.loads((ROOT / "provenance.json").read_text(encoding="utf-8-sig"))["archives"]
    left, right = [inspect(ROOT / name, records[name], (ROOT / "classes.dex").read_bytes(), args.runtime)
                   for name in NAMES]
    require(set(left) == set(right) and [n for n in left if left[n] != right[n]] == [PROVIDER],
            "expected provider-only control, no hardcoded text in either APK")
    print("PASS: both signed APK payloads are identical except libprovider.so")


if __name__ == "__main__":
    main()
