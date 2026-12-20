"""Independent Androguard/LLVM and optional Unicorn check of the owned APK fixtures."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import zipfile

from androguard.core.bytecodes.apk import APK
from androguard.core.bytecodes.dvm import DalvikVMFormat


ROOT = Path(__file__).resolve().parent
CLASS = "Lcom/example/nativefixture/Smoke;"
JNI = "Java_com_example_nativefixture_Smoke_nativeAnswer"
LEGACY = "call_imported_u32"
LEAF = "guest_imported_u32"
ABI = "lib/arm64-v8a/"
CALLER = (0xd10043ff, 0xf90007fe, 0x9400000c, 0xf94007fe, 0x910043ff, 0xd65f03c0)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def verify_dex(path, dex):
    apk = APK(str(path))
    axml = apk.get_android_manifest_xml()
    require(apk.get_package() == "com.example.nativefixture" and axml.get("split") is None
            and int(axml.get("{http://schemas.android.com/apk/res/android}versionCode"), 0) == 42
            and not apk.get_main_activities() and not apk.get_permissions(), "unexpected manifest")
    [cls] = DalvikVMFormat(dex).get_classes()
    require(cls.get_name() == CLASS and cls.get_superclassname() == "Ljava/lang/Object;", "unexpected class")
    methods = {m.get_name(): m for m in cls.get_methods()}
    require(set(methods) == {"<init>", "answer", "nativeAnswer"}, "extra methods or class initializer")
    native, entry = methods["nativeAnswer"], methods["answer"]
    require((native.get_descriptor(), native.get_access_flags(), native.get_code_off()) == ("(I)I", 0x10A, 0)
            and not native.get_code(), "not a private static native declaration")
    require((entry.get_descriptor(), entry.get_access_flags()) == ("()I", 9), "invalid static caller")
    code = entry.get_code()
    require((code.get_registers_size(), code.get_ins_size(), code.get_outs_size()) == (1, 0, 1), "unexpected D8 registers")
    require([(i.get_name(), i.get_output()) for i in entry.get_instructions()] == [
        ("const/16", "v0, 37"), ("invoke-static", f"v0, {CLASS}->nativeAnswer(I)I"),
        ("move-result", "v0"), ("return", "v0")], "D8 caller body mismatch")


def elf_loads(raw):
    require(raw[:7] == b"\x7fELF\x02\x01\x01" and struct.unpack_from("<HH", raw, 16) == (3, 183),
            "not little-endian AArch64 ET_DYN")
    off = struct.unpack_from("<Q", raw, 32)[0]
    size, count = struct.unpack_from("<HH", raw, 54)
    require(off == 64 and size == 56 and count == 6, "unexpected fixture program table")
    rows = [struct.unpack_from("<IIQQQQQQ", raw, off + size*i) for i in range(count)]
    loads = [row for row in rows if row[0] == 1]
    require([p[1] for p in loads] == [4, 5, 6], "expected nonoverlapping R/RX/RW loads")
    return loads


def view(raw, va, size, flags):
    [seg] = [p for p in elf_loads(raw) if p[1] == flags and p[3] <= va and p[3] + p[5] >= va + size]
    start = seg[2] + va - seg[3]
    return raw[start:start + size]


def llvm(raw, path):
    path.write_bytes(raw)
    return subprocess.check_output(["llvm-readelf", "-W", "-d", "-r", "--dyn-syms", str(path)], text=True)


def defined(text, name, size):
    m = re.search(r"^\s*\d+:\s+([0-9a-f]+)\s+" + str(size) +
                  r"\s+FUNC\s+GLOBAL\s+DEFAULT\s+\d+\s+" + re.escape(name) + r"\s*$", text, re.M)
    require(m, f"missing exact dynamic function export {name}")
    return int(m[1], 16)


def verify_elf(c, p, expected_entry, value, tmp):
    ct, pt = llvm(c, tmp / "libconsumer.so"), llvm(p, tmp / "libprovider.so")
    require(ct.count("(NEEDED)") == 1 and "Shared library: [libprovider.so]" in ct and
            "Library soname: [libconsumer.so]" in ct and "Library soname: [libprovider.so]" in pt and
            "(NEEDED)" not in pt, "unexpected SONAME/DT_NEEDED")
    require((JNI in ct) == (expected_entry == JNI) and (LEGACY in ct) == (expected_entry == LEGACY)
            and JNI not in pt and LEGACY not in pt, "JNI symbol aliases unexpectedly present")
    reloc = re.search(r"^\s*([0-9a-f]+)\s+0000000200000402\s+R_AARCH64_JUMP_SLOT\s+"
                      r"0{16}\s+guest_imported_u32 \+ 0\s*$", ct, re.M)
    require(reloc and ct.count("R_AARCH64_JUMP_SLOT") == 1 and "JUMP_SLOT" not in pt,
            "expected one standard JUMP_SLOT import")
    entry, slot, target = defined(ct, expected_entry, 24), int(reloc[1], 16), defined(pt, LEAF, 8)
    require(struct.unpack("<6I", view(c, entry, 24, 5)) == CALLER and
            struct.unpack("<2I", view(p, target, 8, 5)) == (0x52800000 | value << 5, 0xd65f03c0),
            "unexpected 24-byte caller or 8-byte provider text")
    require(len(view(c, slot, 8, 6)) == 8, "GOT slot must be file-backed writable non-executable")
    return entry, slot, target


def execute(c, p, entry, slot, target, value, c_bias, p_bias):
    import unicorn as u
    from unicorn import arm64_const as regs

    emu = u.Uc(u.UC_ARCH_ARM64, u.UC_MODE_ARM)
    mapped = []
    for raw, bias in ((c, c_bias), (p, p_bias)):
        for _, flags, off, va, _, filesz, memsz, alignment in elf_loads(raw):
            lo, hi = (bias + va) & ~4095, (bias + va + memsz + 4095) & ~4095
            require(not bias % alignment, "invalid image bias")
            emu.mem_map(lo, hi - lo, u.UC_PROT_READ | u.UC_PROT_WRITE)
            emu.mem_write(bias + va, raw[off:off + filesz])
            final = u.UC_PROT_READ | (u.UC_PROT_EXEC if flags & 1 else 0) | (u.UC_PROT_WRITE if flags & 2 else 0)
            mapped.append((lo, hi - lo, final))
    emu.mem_write(c_bias + slot, struct.pack("<Q", p_bias + target))
    for area in mapped:
        emu.mem_protect(*area)
    sp, stop = 0x60001000, 0x70000000
    emu.mem_map(sp - 4096, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    for reg, val in [(regs.UC_ARM64_REG_X0, 0), (regs.UC_ARM64_REG_X1, 0), (regs.UC_ARM64_REG_X2, 37),
                     (regs.UC_ARM64_REG_X30, stop), (regs.UC_ARM64_REG_SP, sp)]:
        emu.reg_write(reg, val)
    trace = []
    emu.hook_add(u.UC_HOOK_CODE, lambda _m, pc, _n, _d: trace.append(pc))
    emu.emu_start(c_bias + entry, stop, timeout=1000000, count=12)
    plt = c_bias + entry + 8 + ((CALLER[2] & 0x03FFFFFF) << 2)
    expected = ([c_bias + entry + i for i in (0, 4, 8)] + [plt + i for i in (0, 4, 8, 12)] +
                [p_bias + target, p_bias + target + 4] + [c_bias + entry + i for i in (12, 16, 20)])
    require(trace == expected and emu.reg_read(regs.UC_ARM64_REG_PC) == stop and
            emu.reg_read(regs.UC_ARM64_REG_X0) == value and emu.reg_read(regs.UC_ARM64_REG_X2) == 37 and
            emu.reg_read(regs.UC_ARM64_REG_X30) == stop and emu.reg_read(regs.UC_ARM64_REG_SP) == sp,
            "independent exact ARM path/register mismatch")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--unicorn", action="store_true", help="run the two owned ARM pairs in guest emulation")
    args = ap.parse_args()
    report = json.loads((ROOT / "provenance.json").read_text(encoding="utf-8-sig"))
    with tempfile.TemporaryDirectory(prefix="signed-jni-inspect-") as work:
        for name, value, symbol in [("jni-plt-42.apk", 42, JNI), ("jni-plt-99.apk", 99, JNI),
                                    ("jni-plt-wrong-symbol.apk", 42, LEGACY)]:
            path = ROOT / name
            provenance = report["archives"][name]
            require(sha(path.read_bytes()) == provenance["apk_sha256"], "APK hash changed")
            with zipfile.ZipFile(path) as z:
                contents = {n: z.read(n) for n in z.namelist()}
            require({k: sha(v) for k, v in contents.items()} == provenance["payload_sha256"], "payload changed")
            verify_dex(path, contents["classes.dex"])
            c, p = contents[ABI + "libconsumer.so"], contents[ABI + "libprovider.so"]
            entry, slot, target = verify_elf(c, p, symbol, value, Path(work))
            print(f"{name}: D8 arg 37; export {symbol} at 0x{entry:x}; ordinary slot 0x{slot:x}; leaf {value}")
            if args.unicorn and symbol == JNI:
                for c_bias, p_bias in ((0x40000000, 0x40100000), (0x40300000, 0x40200000)):
                    execute(c, p, entry, slot, target, value, c_bias, p_bias)
                print(f"{name}: Unicorn returned {value} through 12 instructions at both biases")


if __name__ == "__main__":
    main()
