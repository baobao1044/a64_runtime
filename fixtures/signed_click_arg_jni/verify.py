"""Independent D8/ELF inspection and optional same-provider ARM64 guest execution."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import runpy
import struct
import tempfile
import zipfile

from androguard.core.bytecodes.apk import APK
from androguard.core.bytecodes.dvm import DalvikVMFormat


ROOT = Path(__file__).resolve().parent
BASE = runpy.run_path(str(ROOT.parent / "signed_click_jni" / "verify.py"))
ELF = runpy.run_path(str(ROOT.parent / "signed_jni_plt" / "verify.py"))
body, body_matches = BASE["body"], BASE["body_matches"]
ACT, BUTTON, SMOKE, LISTENER, NS = (BASE[k] for k in ("ACT", "BUTTON", "SMOKE", "LISTENER", "NS"))
require = BASE["require"]
VIEW = "Landroid/view/View;"
CONSUMER = "lib/arm64-v8a/libconsumer.so"
PROVIDER = "lib/arm64-v8a/libprovider.so"
NAME = "click-arg-jni.apk"


def dex_details(dex):
    classes = {c.get_name(): c for c in DalvikVMFormat(dex).get_classes()}
    require(set(classes) == {ACT, SMOKE}, "unexpected class (including any JVM test double)")
    activity, sm_class = classes[ACT], classes[SMOKE]
    require(activity.get_superclassname() == "Landroid/app/Activity;" and activity.get_interfaces() == [LISTENER]
            and [(f.get_name(), f.get_descriptor(), f.get_access_flags()) for f in activity.get_fields()]
            == [("button", BUTTON, 2), ("count", "I", 2)] and not sm_class.get_fields(), "unexpected API/fields")
    act = {m.get_name(): m for m in activity.get_methods()}
    sm = {m.get_name(): m for m in sm_class.get_methods()}
    require(set(act) == {"<init>", "onCreate", "onClick"} and set(sm) == {"<init>", "answer", "nativeAnswer"},
            "unexpected methods or class initializer")
    click, create, answer = body(act["onClick"]), body(act["onCreate"]), body(sm["answer"])
    ops = lambda item: [(r["pc"], r["op"], r["operands"]) for r in item["disassembly"]]
    require(body_matches(click, (3, 2, 2, 23)) and act["onClick"].get_descriptor() == f"({VIEW})V"
            and act["onClick"].get_access_flags() == 1 and ops(click) == [
        (0, "iget-object", f"v0, v1, {ACT}->button {BUTTON}"), (2, "if-eq", "v2, v0, +3"),
        (4, "return-void", ""), (5, "iget", f"v2, v1, {ACT}->count I"),
        (7, "add-int/lit8", "v2, v2, 1"), (9, "iput", f"v2, v1, {ACT}->count I"),
        (11, "invoke-static", f"v2, {SMOKE}->answer(I)I"), (14, "move-result", "v2"),
        (15, "invoke-static", "v2, Ljava/lang/Integer;->toString(I)Ljava/lang/String;"),
        (18, "move-result-object", "v2"),
        (19, "invoke-virtual", f"v0, v2, {BUTTON}->setText(Ljava/lang/CharSequence;)V"),
        (22, "return-void", "")], "D8 click does not forward the exact incremented field-backed register")
    original = DalvikVMFormat((ROOT.parent / "signed_click/classes.dex").read_bytes()).get_classes()[0]
    for m in original.get_methods():
        name = m.get_name()
        if name in ("<init>", "onCreate"):
            old, new = body(m), body(act[name])
            require({k: v for k, v in old.items() if k != "code_off"} == {k: v for k, v in new.items() if k != "code_off"},
                    "startup changed from own original Button fixture")
    require(body_matches(answer, (1, 1, 1, 5)) and sm["answer"].get_descriptor() == "(I)I" and
            sm["answer"].get_access_flags() == 9 and ops(answer) == [
                (0, "invoke-static", f"v0, {SMOKE}->nativeAnswer(I)I"),
                (3, "move-result", "v0"), (4, "return", "v0")], "Smoke must pass its actual incoming argument")
    n = sm["nativeAnswer"]
    require((n.get_descriptor(), n.get_access_flags(), n.get_code_off()) == ("(I)I", 0x10A, 0),
            "production private static native declaration missing")
    return {"onClick": click, "onCreate": create, "Smoke.answer": answer,
            "Smoke.nativeAnswer": {"id": n.get_method_idx(), "flags": n.get_access_flags(), "code_off": n.get_code_off()}}


def inspect_elf(c, p, tmp):
    llvm, defined, view = (ELF[k] for k in ("llvm", "defined", "view"))
    ct = llvm(c, tmp / "libconsumer.so")
    pt = llvm(p, tmp / "libprovider.so")
    require("Shared library: [libprovider.so]" in ct and "Library soname: [libconsumer.so]" in ct and
            "Library soname: [libprovider.so]" in pt and "(NEEDED)" not in pt, "unexpected linkage")
    reloc = re.search(r"^\s*([0-9a-f]+)\s+0000000200000402\s+R_AARCH64_JUMP_SLOT\s+"
                      r"0{16}\s+guest_imported_u32 \+ 0\s*$", ct, re.M)
    require(reloc and ct.count("R_AARCH64_JUMP_SLOT") == 1, "missing single standard PLT relocation")
    entry = defined(ct, ELF["JNI"], 24)
    target = defined(pt, ELF["LEAF"], 8)
    slot = int(reloc[1], 16)
    require(struct.unpack("<6I", view(c, entry, 24, 5)) == ELF["CALLER"] and
            struct.unpack("<2I", view(p, target, 8, 5)) == (0x11001c40, 0xd65f03c0) and
            len(view(c, slot, 8, 6)) == 8, "actual provider ELF words/permissions mismatch")
    return entry, slot, target


def execute_pair(c, p, entry, slot, target, cb, pb):
    import unicorn as u
    from unicorn import arm64_const as r

    engine = u.Uc(u.UC_ARCH_ARM64, u.UC_MODE_ARM)
    mappings = []
    for raw, bias in ((c, cb), (p, pb)):
        for _, flags, off, va, _, filesz, memsz, alignment in ELF["elf_loads"](raw):
            lo, hi = (bias + va) & ~4095, (bias + va + memsz + 4095) & ~4095
            require(bias % alignment == 0, "unaligned guest bias")
            engine.mem_map(lo, hi - lo, u.UC_PROT_READ | u.UC_PROT_WRITE)
            engine.mem_write(bias + va, raw[off:off + filesz])
            perm = u.UC_PROT_READ | (u.UC_PROT_EXEC if flags & 1 else 0) | (u.UC_PROT_WRITE if flags & 2 else 0)
            mappings.append((lo, hi - lo, perm))
    engine.mem_write(cb + slot, struct.pack("<Q", pb + target))
    for mapping in mappings:
        engine.mem_protect(*mapping)
    sp, stop = 0x60001000, 0x70000000
    engine.mem_map(sp - 4096, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    trace = []
    engine.hook_add(u.UC_HOOK_CODE, lambda _e, address, _n, _u: trace.append(address))
    plt = cb + entry + 8 + ((ELF["CALLER"][2] & 0x03FFFFFF) << 2)
    path = [cb + entry + i for i in (0, 4, 8)] + [plt + i for i in (0, 4, 8, 12)] + \
           [pb + target, pb + target + 4] + [cb + entry + i for i in (12, 16, 20)]
    values = []
    for arg in (1, 2):
        trace.clear()
        for reg, value in ((r.UC_ARM64_REG_X0, 0x1100), (r.UC_ARM64_REG_X1, 0x2200), (r.UC_ARM64_REG_X2, arg),
                           (r.UC_ARM64_REG_SP, sp), (r.UC_ARM64_REG_X30, stop)):
            engine.reg_write(reg, value)
        engine.emu_start(cb + entry, stop, timeout=1000000, count=12)
        got = engine.reg_read(r.UC_ARM64_REG_X0)
        require(trace == path and got == arg + 7 and engine.reg_read(r.UC_ARM64_REG_X2) == arg and
                engine.reg_read(r.UC_ARM64_REG_SP) == sp and engine.reg_read(r.UC_ARM64_REG_X30) == stop and
                engine.reg_read(r.UC_ARM64_REG_PC) == stop, "same provider did not consume current W2 value")
        values.append(got)
    return values


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--unicorn", action="store_true")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    path = ROOT / NAME
    provenance = json.loads((ROOT / "provenance.json").read_text(encoding="utf-8-sig"))
    record = provenance["archives"][NAME]
    require(hashlib.sha256(path.read_bytes()).hexdigest() == record["apk_sha256"], "signed fixture changed")
    manifest = APK(str(path)).get_android_manifest_xml()
    [act] = manifest.findall("./application/activity")
    require(manifest.get("package") == "com.example.clickfixture" and int(manifest.get(NS + "versionCode"), 0) == 42
            and act.get(NS + "name") == ".MainActivity" and act.get(NS + "exported") == "true", "manifest changed")
    with zipfile.ZipFile(path) as apk:
        require(apk.namelist() == ["AndroidManifest.xml", "classes.dex", CONSUMER, PROVIDER] and apk.testzip() is None,
                "unexpected APK contents")
        payload = {n: apk.read(n) for n in apk.namelist()}
    require({n: hashlib.sha256(b).hexdigest() for n, b in payload.items()} == record["payload_sha256"] and
            payload["classes.dex"] == (ROOT / "classes.dex").read_bytes() and
            payload[PROVIDER] == (ROOT / "libprovider.so").read_bytes() and
            payload[CONSUMER] == (ROOT.parent / "signed_jni_plt/libconsumer.so").read_bytes(), "payload or ELF identity changed")
    trace = dex_details(payload["classes.dex"])
    c, p = payload[CONSUMER], payload[PROVIDER]
    with tempfile.TemporaryDirectory(prefix="same-jni-provider-inspect-") as tmp:
        entry, slot, target = inspect_elf(c, p, Path(tmp))
    trace["provider"] = {"consumer_entry": hex(entry), "GOT_slot": hex(slot), "provider_entry": hex(target),
                         "words": ["0x11001c40", "0xd65f03c0"]}
    if args.unicorn:
        trace["unicorn"] = [execute_pair(c, p, entry, slot, target, cb, pb) for cb, pb in
                            ((0x40000000, 0x40100000), (0x40300000, 0x40200000))]
    if args.json:
        print(json.dumps(trace, indent=2))
    else:
        print("PASS: exact field-backed D8 argument and 8-byte W2 + 7 provider in the single signed APK")
        if args.unicorn:
            print(f"PASS: one mapped provider per bias, W2 1/2 => {trace['unicorn']}; 12 guest instructions per call")


if __name__ == "__main__":
    main()
