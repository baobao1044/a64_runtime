"""Independently compare actual signed AXML/DEX and the two click control-flow layouts."""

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
BUTTON = "Landroid/widget/Button;"
LISTENER = "Landroid/view/View$OnClickListener;"
NS = "{http://schemas.android.com/apk/res/android}"
EVENTS = ["initial=0", "wrong1=0", "click1=1", "wrong2=1", "click2=2"]


def require(ok, why):
    if not ok:
        raise ValueError(why)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def decode(method):
    code = method.get_code()
    pc, rows = 0, []
    for i in method.get_instructions():
        width = i.get_length() // 2
        rows.append({"pc": pc, "width": width, "op": i.get_name(), "operands": i.get_output(),
                     "bytes_le": i.get_raw().hex()})
        pc += width
    require(pc == code.get_insns_size() and code.get_tries_size() == 0, "unexpected DEX body structure")
    return {"id": method.get_method_idx(), "offset": method.get_code_off(), "flags": method.get_access_flags(),
            "prototype": method.get_descriptor(), "registers": code.get_registers_size(),
            "inputs": code.get_ins_size(), "outs": code.get_outs_size(), "units": pc, "rows": rows}


def pc_trace(rows, equal):
    by_pc = {row["pc"]: row for row in rows}
    pc, trace = 0, []
    for _ in range(16):
        row = by_pc[pc]
        trace.append(pc)
        if row["op"] == "return-void":
            return trace
        if (row["op"] == "if-eq" and equal) or (row["op"] == "if-ne" and not equal):
            pc += int(row["operands"].rsplit(", ", 1)[1], 16)
        else:
            pc += row["width"]
    raise ValueError("unexpected fixture path length")


def inspect(tag, records):
    name = f"click-general-{tag}.apk"
    path = ROOT / name
    meta = records[name]
    require(sha(path.read_bytes()) == meta["apk_sha256"] and meta["jvm_event_oracle"] == EVENTS,
            "fixture archive or JVM provenance changed")
    apk = APK(str(path))
    root = apk.get_android_manifest_xml()
    [activity] = root.findall("./application/activity")
    [intent] = activity.findall("intent-filter")
    sdk = root.find("uses-sdk")
    require(root.get("package") == PKG and int(root.get(NS + "versionCode"), 0) == 42 and
            sdk.get(NS + "minSdkVersion") == "24" and sdk.get(NS + "targetSdkVersion") == "28" and
            activity.get(NS + "name") == ".MainActivity" and activity.get(NS + "exported") == "true" and
            intent.find("action").get(NS + "name") == "android.intent.action.MAIN" and
            intent.find("category").get(NS + "name") == "android.intent.category.LAUNCHER" and
            not apk.get_permissions(), "manifest package or launcher metadata changed")
    with zipfile.ZipFile(path) as z:
        require(z.namelist() == ["AndroidManifest.xml", "classes.dex"] and z.testzip() is None, "unexpected ZIP contents")
        manifest, dex = (z.read(n) for n in z.namelist())
    require(sha(manifest) == meta["payload_sha256"]["AndroidManifest.xml"] and
            sha(dex) == meta["payload_sha256"]["classes.dex"] and
            dex == (ROOT / f"classes-{tag}.dex").read_bytes(), "APK payload is not the checked-in D8")
    [cls] = DalvikVMFormat(dex).get_classes()
    require(cls.get_name() == ACT and cls.get_access_flags() == 0x11 and cls.get_interfaces() == [LISTENER]
            and cls.get_superclassname() == "Landroid/app/Activity;", "class hierarchy/API metadata changed")
    require([(f.get_field_idx(), f.get_name(), f.get_descriptor(), f.get_access_flags()) for f in cls.get_fields()]
            == [(0, "button", BUTTON, 2), (1, "count", "I", 2)], "field/API metadata changed")
    methods = {m.get_name(): decode(m) for m in cls.get_methods()}
    require(set(methods) == {"<init>", "onCreate", "onClick"} and
            methods["onClick"]["prototype"] == "(Landroid/view/View;)V" and methods["onClick"]["flags"] == 1,
            "method/API metadata changed")
    correct = pc_trace(methods["onClick"]["rows"], True)
    wrong = pc_trace(methods["onClick"]["rows"], False)
    return manifest, methods, correct, wrong


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--json", action="store_true", help="print exact DEX method disassembly and inferred branch traces")
    args = ap.parse_args()
    records = json.loads((ROOT / "provenance.json").read_text(encoding="utf-8-sig"))["archives"]
    verified = {tag: inspect(tag, records) for tag in ("A", "B")}
    am, a, ac, aw = verified["A"]
    bm, b, bc, bw = verified["B"]
    require(am == bm, "variant changed the binary manifest")
    for name in ("<init>", "onCreate"):
        require({k: v for k, v in a[name].items() if k != "offset"} ==
                {k: v for k, v in b[name].items() if k != "offset"}, "variant changed ctor/onCreate body/shape")
    require(a["onClick"]["units"] == 19 and b["onClick"]["units"] == 18 and
            a["onClick"]["rows"][1]["op"] == "if-eq" and b["onClick"]["rows"][1]["op"] == "if-ne" and
            ac == [0, 2, 5, 7, 9, 11, 14, 15, 18] and aw == [0, 2, 4] and
            bc == [0, 2, 4, 6, 8, 10, 13, 14, 17] and bw == [0, 2, 17], "expected different D8 branch directions and paths")
    if args.json:
        print(json.dumps({tag: {"methods": seq[1], "matched_click_pc": seq[2], "wrong_click_pc": seq[3]}
                          for tag, seq in verified.items()}, indent=2))
    else:
        print("PASS: same AXML, fields, constructor and onCreate; variant A if-eq/19u vs variant B if-ne/18u")
        print("PASS: same genuine JVM labels 0/0/1/1/2; matched and wrong click trace lengths 9 and 3")


if __name__ == "__main__":
    main()
