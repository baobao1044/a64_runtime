"""Independently decode genuine D8 output and run a bounded textual instruction oracle."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import zipfile

from androguard.core.bytecodes.apk import APK
from androguard.core.bytecodes.dvm import DalvikVMFormat


ROOT = Path(__file__).resolve().parent
PKG = "com.example.dexshared"
CLASS = "Lcom/example/dexshared/Branches;"
CASES = {"countUp": (3, 368, 3, 11, 42, 35, 10), "countDown": (2, 316, 4, 17, 42, 43, 16),
         "control": (1, 260, 2, 19, -17, 20, 18)}


def require(ok, why):
    if not ok:
        raise ValueError(why)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def int32(n):
    return (n + 2 ** 31) % 2 ** 32 - 2 ** 31


def oracle(decoded):
    """Run only the decoded, owned ISA subset; consume instruction records from Androguard."""
    rows = {row["pc"]: row for row in decoded}
    pc, trace, slots = 0, [], {}
    for _ in range(256):
        row = rows[pc]
        trace.append(pc)
        op, out = row["op"], row["operands"].split(", ")
        advance = pc + row["width"]
        if op in ("const/4", "const/16"):
            slots[out[0]] = int(out[1], 10)
        elif op == "add-int/lit8":
            slots[out[0]] = int32(slots[out[1]] + int(out[2], 10))
        elif op == "add-int/2addr":
            slots[out[0]] = int32(slots[out[0]] + slots[out[1]])
        elif op == "goto":
            advance = pc + int(out[0], 16)
        elif op == "if-eqz":
            if slots[out[0]] == 0:
                advance = pc + int(out[1], 16)
        elif op in ("if-ne", "if-ge"):
            left, right = slots[out[0]], slots[out[1]]
            if (op == "if-ne" and left != right) or (op == "if-ge" and left >= right):
                advance = pc + int(out[2], 16)
        elif op == "return":
            return slots[out[0]], trace
        else:
            raise ValueError(f"outside fixture oracle subprofile: {op}")
        pc = advance
    raise ValueError("fixture did not terminate in the bounded oracle")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--json", action="store_true", help="print decoded PCs and independent traces as JSON")
    ap.add_argument("--runtime", type=Path, help="also compare the Rust apk-dex command after decoder support")
    args = ap.parse_args()
    apk = ROOT / "decoder-variants.apk"
    record = json.loads((ROOT / "provenance.json").read_text(encoding="utf-8-sig"))
    require(digest(apk.read_bytes()) == record["apk_sha256"], "APK hash mismatch")
    with zipfile.ZipFile(apk) as z:
        require(z.namelist() == ["AndroidManifest.xml", "classes.dex"] and z.testzip() is None,
                "unexpected APK ZIP contents")
        dex = z.read("classes.dex")
    require(dex == (ROOT / "classes.dex").read_bytes() and digest(dex) == record["dex_sha256"],
            "APK DEX differs from original D8 bytes")
    parsed = APK(str(apk))
    require(parsed.get_package() == PKG and not parsed.get_main_activities() and not parsed.get_permissions(),
            "unexpected manifest")
    [cls] = DalvikVMFormat(dex).get_classes()
    require(cls.get_name() == CLASS and cls.get_access_flags() == 0x11 and not cls.get_fields(), "unexpected DEX class")
    methods = {m.get_name(): m for m in cls.get_methods()}
    require(set(methods) == {"<init>", *CASES}, "unexpected methods or class initializer")
    results = {}
    for name, (method_id, off, registers, units, expected, steps, ret_pc) in CASES.items():
        method = methods[name]
        code = method.get_code()
        require((method.get_descriptor(), method.get_access_flags(), method.get_method_idx(), method.get_code_off())
                == ("()I", 9, method_id, off) and (code.get_registers_size(), code.get_ins_size(),
                code.get_outs_size(), code.get_insns_size(), code.get_tries_size()) == (registers, 0, 0, units, 0),
                "D8 method profile differs from pinned output")
        pc, rows = 0, []
        for instruction in method.get_instructions():
            width = instruction.get_length() // 2
            rows.append({"pc": pc, "width": width, "op": instruction.get_name(), "operands": instruction.get_output(),
                         "bytes_le": instruction.get_raw().hex()})
            pc += width
        require(pc == units, "independent DEX disassembler disagreed with declared code units")
        actual, trace = oracle(rows)
        require(actual == expected == record["jvm_oracle"][name] and len(trace) == steps and trace[-1] == ret_pc
                and len(set(trace)) < len(trace), "D8 arithmetic/loop trace disagrees with expected Java result")
        if args.runtime:
            out = subprocess.check_output([str(args.runtime.resolve()), "apk-dex", str(apk), CLASS, name], text=True)
            require(f"result={actual}" in out.split(), "Rust result differs from Java/DEX oracles")
        if not args.json:
            print(f"{name}: method ID {method_id}, {registers} registers, {units} code units, {steps} guest steps -> {actual}")
        results[name] = {"method_id": method_id, "code_off": off, "registers": registers, "code_units": units,
                         "result": actual, "executed_instructions": steps, "return_pc": ret_pc,
                         "disassembly": rows, "oracle_pc_trace": trace}
    if args.json:
        print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
