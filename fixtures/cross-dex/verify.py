"""Independent archive and optional Androguard checks. No Android runtime needed."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import zipfile

ROOT = Path(__file__).resolve().parent
ENTRY = "Lcom/example/cross/Entry;"
HELPER = "Lcom/example/cross/Helper;"
NAMES = ["AndroidManifest.xml", "classes.dex", "classes2.dex"]


def check(ok, msg):
    if not ok:
        raise ValueError(msg)


def inspect_external(path, members, value):
    from androguard.core.bytecodes.apk import APK
    from androguard.core.bytecodes.dvm import DalvikVMFormat
    manifest = APK(str(path))
    check(manifest.get_package() == "com.example.cross" and
          not manifest.get_main_activities(), "unexpected manifest")
    methods = []
    for filename, owner, method in (("classes.dex", ENTRY, "answer"), ("classes2.dex", HELPER, "value")):
        vm = DalvikVMFormat(members[filename])
        classes = list(vm.get_classes())
        check(len(classes) == 1 and classes[0].get_name() == owner, "class in wrong unit")
        candidates = [m for m in classes[0].get_methods() if m.get_name() == method and
                      m.get_descriptor() == "()I" and m.get_access_flags() == 9]
        check(len(candidates) == 1, "wrong method")
        methods.append(candidates[0])
    a, b = [list(method.get_instructions()) for method in methods]
    actual = lambda insns: [(i.get_name(), i.get_output().split(" #")[0]) for i in insns]
    check(actual(a) == [("invoke-static", HELPER + "->value()I"), ("move-result", "v0"), ("return", "v0")],
          "caller body mismatch")
    check(actual(b) == [("const/16", f"v0, {value}"), ("return", "v0")], "callee body mismatch")
    ref_idx = struct.unpack_from("<H", a[0].get_raw(), 2)[0]
    def_idx = methods[1].get_method_idx()
    check((ref_idx, def_idx) == (2, 1), "bytecode should expose distinct DEX-local indices")
    print(f"{path.name}: Androguard: {ENTRY}->answer()I -> {HELPER}->value()I; "
          f"DEX1 ref {ref_idx}, DEX2 def {def_idx}, leaf literal {value}")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--androguard", action="store_true")
    args = p.parse_args()
    expected = json.loads((ROOT / "provenance.json").read_text())["archives"]
    archives = []
    for name, value, order in (("cross-42.apk", 42, NAMES), ("cross-99.apk", 99, NAMES),
                               ("cross-reverse.apk", 42, list(reversed(NAMES)))):
        path = ROOT / name
        check(hashlib.sha256(path.read_bytes()).hexdigest() == expected[name]["sha256"], "artifact mismatch")
        with zipfile.ZipFile(path) as z:
            check(z.namelist() == order and z.testzip() is None, "member order or CRC mismatch")
            members = {k: z.read(k) for k in order}
        archives.append(members)
        if args.androguard:
            inspect_external(path, members, value)
    base, other, reverse = archives
    check(base == reverse, "ordering control must have identical uncompressed members")
    check([k for k in NAMES if base[k] != other[k]] == ["classes2.dex"], "non-isolated variant")
    print("PASS: only classes2.dex changes between 42 and 99; reverse differs only in member order.")


if __name__ == "__main__":
    main()
