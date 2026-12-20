"""Independently compare signed fixture bodies, exact D8 click/JNI paths and signer controls."""

import argparse
import hashlib
import json
from pathlib import Path
import zipfile

from androguard.core.bytecodes.apk import APK
from androguard.core.bytecodes.dvm import DalvikVMFormat


ROOT = Path(__file__).resolve().parent
PKG = "com.example.clickfixture"
ACT = "Lcom/example/clickfixture/MainActivity;"
SMOKE = "Lcom/example/nativefixture/Smoke;"
BUTTON = "Landroid/widget/Button;"
LISTENER = "Landroid/view/View$OnClickListener;"
NS = "{http://schemas.android.com/apk/res/android}"
PROVIDER = "lib/arm64-v8a/libprovider.so"
CASES = (("click-jni-42.apk", 42), ("click-jni-99.apk", 99), ("click-jni-wrong-signer.apk", 42))


def require(ok, why):
    if not ok:
        raise ValueError(why)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def inspect_apk(name, value, record, standalone):
    path = ROOT / name
    require(sha(path.read_bytes()) == record["apk_sha256"], "reference signed APK hash changed")
    external = APK(str(path))
    root = external.get_android_manifest_xml()
    [activity] = root.findall("./application/activity")
    [intent] = activity.findall("intent-filter")
    sdk = root.find("uses-sdk")
    require(root.get("package") == PKG and int(root.get(NS + "versionCode"), 0) == 42 and
            sdk.get(NS + "minSdkVersion") == "24" and sdk.get(NS + "targetSdkVersion") == "28" and
            activity.get(NS + "name") == ".MainActivity" and activity.get(NS + "exported") == "true" and
            intent.find("action").get(NS + "name") == "android.intent.action.MAIN" and
            intent.find("category").get(NS + "name") == "android.intent.category.LAUNCHER" and
            not external.get_permissions(), "unexpected manifest")
    with zipfile.ZipFile(path, "r") as z:
        require(z.namelist() == ["AndroidManifest.xml", "classes.dex", "lib/arm64-v8a/libconsumer.so", PROVIDER]
                and z.testzip() is None, "unexpected signed ZIP members")
        payload = {name: z.read(name) for name in z.namelist()}
    require({k: sha(b) for k, b in payload.items()} == record["payload_sha256"] and
            payload["classes.dex"] == standalone, "archive bytes did not match approved inputs")
    require(record["jvm_test_double_events"] == ["initial=0", "wrong1=0", f"click1={value + 1}",
                                                f"wrong2={value + 1}", f"click2={value + 2}"],
            "independent recorded JVM event trace is wrong")
    return payload


def body(m):
    code = m.get_code()
    pc, rows = 0, []
    for i in m.get_instructions():
        rows.append({"pc": pc, "op": i.get_name(), "operands": i.get_output(), "bytes_le": i.get_raw().hex()})
        pc += i.get_length() // 2
    require(pc == code.get_insns_size() and code.get_tries_size() == 0, "unexpected dex code shape")
    return {"id": m.get_method_idx(), "code_off": m.get_code_off(), "registers": code.get_registers_size(),
            "inputs": code.get_ins_size(), "outs": code.get_outs_size(), "units": pc, "disassembly": rows}


def body_matches(body_record, shape):
    return (body_record["registers"], body_record["inputs"], body_record["outs"], body_record["units"]) == shape


def decode_dex(dex):
    classes = {c.get_name(): c for c in DalvikVMFormat(dex).get_classes()}
    require(set(classes) == {ACT, SMOKE}, "unexpected extra class or test double in packaged DEX")
    activity, glue = classes[ACT], classes[SMOKE]
    require(activity.get_superclassname() == "Landroid/app/Activity;" and activity.get_interfaces() == [LISTENER]
            and [(f.get_name(), f.get_descriptor(), f.get_access_flags()) for f in activity.get_fields()]
            == [("button", BUTTON, 2), ("count", "I", 2)] and not glue.get_fields(),
            "activity or JNI class API changed")
    act = {m.get_name(): m for m in activity.get_methods()}
    sm = {m.get_name(): m for m in glue.get_methods()}
    require(set(act) == {"<init>", "onCreate", "onClick"} and set(sm) == {"<init>", "answer", "nativeAnswer"},
            "unexpected class initializer or methods")
    on_click, on_create, answer = body(act["onClick"]), body(act["onCreate"]), body(sm["answer"])
    until = lambda item: [(r["op"], r["operands"]) for r in item["disassembly"]]
    require(body_matches(on_click, (4, 2, 2, 26)) and act["onClick"].get_descriptor() == "(Landroid/view/View;)V"
            and act["onClick"].get_access_flags() == 1 and until(on_click) == [
                ("iget-object", f"v0, v2, {ACT}->button {BUTTON}"), ("if-eq", "v3, v0, +3"), ("return-void", ""),
                ("iget", f"v3, v2, {ACT}->count I"), ("add-int/lit8", "v3, v3, 1"),
                ("iput", f"v3, v2, {ACT}->count I"), ("invoke-static", f"{SMOKE}->answer()I"),
                ("move-result", "v3"), ("iget", f"v1, v2, {ACT}->count I"), ("add-int/2addr", "v3, v1"),
                ("invoke-static", "v3, Ljava/lang/Integer;->toString(I)Ljava/lang/String;"), ("move-result-object", "v3"),
                ("invoke-virtual", f"v0, v3, {BUTTON}->setText(Ljava/lang/CharSequence;)V"), ("return-void", "")],
            "unexpected exact D8 click/JNI/formatting code")
    original_cls = DalvikVMFormat((ROOT.parent / "signed_click" / "classes.dex").read_bytes()).get_classes()[0]
    original = {m.get_name(): body(m) for m in original_cls.get_methods() if m.get_name() in ("<init>", "onCreate")}
    for name, old in original.items():
        new = body(act[name])
        require({k: v for k, v in old.items() if k != "code_off"} == {k: v for k, v in new.items() if k != "code_off"},
                "constructor/onCreate instructions changed from click fixture")
    require(body_matches(answer, (1, 0, 1, 7)) and sm["answer"].get_access_flags() == 9 and until(answer) == [
        ("const/16", "v0, 37"), ("invoke-static", f"v0, {SMOKE}->nativeAnswer(I)I"),
        ("move-result", "v0"), ("return", "v0")], "Smoke.answer is not the actual JNI glue")
    native = sm["nativeAnswer"]
    require((native.get_descriptor(), native.get_access_flags(), native.get_code_off()) == ("(I)I", 0x10A, 0),
            "production native declaration missing")
    return {"onClick": on_click, "onCreate": on_create, "Smoke.answer": answer,
            "Smoke.nativeAnswer": {"id": native.get_method_idx(), "flags": native.get_access_flags(), "code_off": 0}}


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    records = json.loads((ROOT / "provenance.json").read_text(encoding="utf-8-sig"))["archives"]
    dex = (ROOT / "classes.dex").read_bytes()
    first, second, wrong = [inspect_apk(name, value, records[name], dex) for name, value in CASES]
    sig = [records[name]["signer_cert_der_sha256"] for name, _ in CASES]
    require(set(first) == set(second) and [n for n in first if first[n] != second[n]] == [PROVIDER] and
            first == wrong and sig[0] == sig[1] != sig[2], "provider-only/signer-only controls failed")
    trace = decode_dex(dex)
    if args.json:
        print(json.dumps(trace, indent=2))
    else:
        print("PASS: same production D8, provider-only positives, signer-only negative")
        print("PASS: Button identity guard -> count update -> actual JNI declaration -> decimal label")
