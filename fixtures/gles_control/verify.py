"""Verify manifest identity, D8 method signatures and words independently with Androguard 3.3.5."""

import hashlib
import json
from pathlib import Path
import zipfile

from androguard.core.bytecodes.apk import APK
from androguard.core.bytecodes.dvm import DalvikVMFormat


ROOT = Path(__file__).resolve().parent
PACKAGE = "com.example.glesfixture"
CLASS = "Lcom/example/glesfixture/Control;"


def check(condition, why):
    if not condition:
        raise ValueError(why)


def main():
    report = json.loads((ROOT / "provenance.json").read_text(encoding="utf-8-sig"))
    reference_manifest = None
    check(set(report["archives"]) == {f"frame-{word}.apk" for word in range(5)}, "missing frame APK")
    for word in range(5):
        name = f"frame-{word}.apk"
        path = ROOT / name
        expected = report["archives"][name]
        check(expected["jvm_word"] == word, "unexpected JVM word")
        check(hashlib.sha256(path.read_bytes()).hexdigest() == expected["apk_sha256"], "APK hash mismatch")
        with zipfile.ZipFile(path) as z:
            check(z.namelist() == ["AndroidManifest.xml", "classes.dex"] and z.testzip() is None,
                  "unexpected archive entries")
            raw_manifest = z.read("AndroidManifest.xml")
            if reference_manifest is None:
                reference_manifest = raw_manifest
            check(raw_manifest == reference_manifest, "binary manifest is not identical across controls")
        apk = APK(str(path))
        check(apk.get_package() == PACKAGE and not apk.get_permissions() and not apk.get_main_activities(),
              "expected package with no permissions and no launcher")
        dex = apk.get_dex()
        check(hashlib.sha256(dex).hexdigest() == expected["dex_sha256"], "DEX hash mismatch")
        [cls] = DalvikVMFormat(dex).get_classes()
        check(cls.get_name() == CLASS, "unexpected class")
        [method] = [m for m in cls.get_methods() if m.get_name() == "frameWord"]
        check(method.get_descriptor() == "()I" and method.get_access_flags() == 0x9,
              "frameWord must be public, static and no-argument returning int")
        decoded = [(i.get_name(), i.get_output()) for i in method.get_instructions()]
        check(decoded == [("const/4", f"v0, {word}"), ("return", "v0")], "unexpected guest instructions")
        print(f"{name}: verified public static frameWord()I = {word} ({expected['role']})")


if __name__ == "__main__":
    main()
