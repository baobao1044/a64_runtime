"""Check signed-code fixture identities and exact D8 symbols with independent Androguard 3.3.5."""

import argparse
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import zipfile

from androguard.core.bytecodes.apk import APK


ROOT = Path(__file__).resolve().parent
NS = "{http://schemas.android.com/apk/res/android}"
CROSS_CHECK = runpy.run_path(str(ROOT.parent / "cross-dex" / "verify.py"))["inspect_external"]
NAMES = ("base.apk", "feature-42.apk", "feature-99.apk")
HELPER = "Lcom/example/cross/Helper;"


def check(condition, reason):
    if not condition:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def parse(apk_path, split, expected):
    check(sha(apk_path.read_bytes()) == expected["apk_sha256"], "APK does not match pinned provenance")
    apk = APK(str(apk_path))
    axml = apk.get_android_manifest_xml()
    check(axml.tag == "manifest" and axml.get("package") == "com.example.cross"
          and int(axml.get(NS + "versionCode"), 0) == 42 and axml.get("split") == split
          and axml.get(NS + "split") is None and not apk.get_main_activities() and not apk.get_permissions(),
          "manifest identity mismatch")
    with zipfile.ZipFile(apk_path) as z:
        check(z.namelist() == ["AndroidManifest.xml", "classes.dex"] and z.testzip() is None,
              "unexpected archive members or CRC")
        manifest, dex = (z.read(name) for name in z.namelist())
    check(sha(manifest) == expected["manifest_sha256"] and sha(dex) == expected["dex_sha256"],
          "unexpected manifest or DEX bytes")
    return manifest, dex


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--runtime", type=Path, help="also execute each provider's integer method alone")
    a = ap.parse_args()
    provenance = json.loads((ROOT / "provenance.json").read_text(encoding="utf-8-sig"))
    records = provenance["archives"]
    check(set(records) == set(NAMES), "unexpected record names")
    base, first, other = [parse(ROOT / name, split, records[name])
                          for name, split in zip(NAMES, (None, "feature_extra", "feature_extra"))]
    check(first[0] == other[0] and first[1] != other[1], "provider swap is not isolated to DEX payload")
    for name, provider, word in zip(NAMES[1:], (first, other), (42, 99)):
        # The shared decoder verifies unique owners and proves that the call-site method
        # index (2 in the base) is different from the definition index (1 in each feature).
        print(f"{name}: checking the independent entry/provider symbols")
        CROSS_CHECK(ROOT / NAMES[0], {"classes.dex": base[1], "classes2.dex": provider[1]}, word)
        if a.runtime:
            output = subprocess.check_output([str(a.runtime.resolve()), "apk-dex", str(ROOT / name),
                                              HELPER, "value"], text=True)
            check(f"method={HELPER}->value()I" in output.split() and f"result={word}" in output.split(),
                  "standalone provider return did not match the JVM fixture oracle")
            print(f"{name}: Windows release `apk-dex` provider returned {word}")
    print("PASS: one unchanged base DEX; same feature identity; D8 helper is isolated to its own APK")


if __name__ == "__main__":
    main()
