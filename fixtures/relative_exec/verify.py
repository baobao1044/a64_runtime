"""Prove the owned fixtures independently of Rust, using ELF metadata and Unicorn 2."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile

from build import ROOT, build

DIGESTS = {
    42: "3a2da4433a97be62959acfbc92d99c3f719381adcb7ce0ad67b7486ab6bbd12f",
    99: "f28695182054d1cc3c21de99c24d56e8b1a69945126dd83e42d8b12c8656ab4a",
}
FUNCTION, SLOT, PAYLOAD, RELA = 0x10254, 0x20260, 0x250, 0x238
SENTINEL = 0x70000000
BIAS = (0x40000000, 0x40100000)
PAGE = 4096


def check(condition, message):
    if not condition:
        raise ValueError(message)


def inspect(b, value):
    check(len(b) == 2040 and hashlib.sha256(b).hexdigest() == DIGESTS[value],
          "only the pinned project-owned ELF is accepted")
    check(b[:7] == bytes.fromhex("7f454c46020101") and
          struct.unpack_from("<HHIQ", b, 16) == (3, 183, 1, 0), "expected AArch64 ET_DYN, e_entry=0")
    phoff = struct.unpack_from("<Q", b, 32)[0]
    phsize, phnum = struct.unpack_from("<HH", b, 54)
    check((phsize, phnum) == (56, 6), "unexpected program headers")
    ph = [struct.unpack_from("<IIQQQQQQ", b, phoff + phsize * i) for i in range(phnum)]
    check([p[0] for p in ph] == [6, 1, 1, 1, 2, 0x6474e551], "unexpected segment type")
    check(ph[-1][1] == 6 and ph[-1][5:7] == (0, 0), "executable or nonempty GNU_STACK")
    loads = ph[1:4]
    check([p[1] for p in loads] == [4, 5, 6], "expected R, RX, RW respectively")

    def file_span(addr, size, flags):
        hits = [p for p in loads if p[1] == flags and p[3] <= addr and addr + size <= p[3] + p[5]]
        check(len(hits) == 1, "not in expected file-backed LOAD")
        p = hits[0]
        return p[2] + addr - p[3]

    dyn = ph[4]
    d = list(struct.iter_unpack("<QQ", b[dyn[2]:dyn[2] + dyn[5]]))
    t = dict(d)
    check(len(t) == len(d) and d[-1] == (0, 0) and
          set(t) == {0, 4, 5, 6, 7, 8, 9, 10, 11, 14, 0x6ffffff9},
          "expected symbol-free static-payload RELA profile without imports")
    check((t[7], t[8], t[9], t[0x6ffffff9]) == (RELA, 24, 24, 1), "expected one RELA")
    dest, info, addend = struct.unpack_from("<QQq", b, file_span(RELA, 24, 4))
    check((dest, info, addend) == (SLOT, 1027, PAYLOAD), "expected R_AARCH64_RELATIVE")
    check(b[file_span(SLOT, 8, 6):][:8] == bytes(8), "pre-relocation slot must be zero")
    check(struct.unpack_from("<I", b, file_span(PAYLOAD, 4, 4))[0] == value, "payload mismatch")
    check(struct.unpack_from("<III", b, file_span(FUNCTION, 12, 5)) ==
          (0xf9400001, 0xb9400020, 0xd65f03c0), "unexpected guest instructions")
    return loads, dest, addend


def oracle(b, value, bias, patched):
    import unicorn as uc
    from unicorn.arm64_const import UC_ARM64_REG_PC, UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X30

    loads, slot, addend = inspect(b, value)
    engine = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
    maps = []
    for _, flags, off, va, _, filesz, memsz, align in loads:
        check(bias % align == 0, "load bias alignment")
        begin = (bias + va) & ~(PAGE - 1)
        end = (bias + va + memsz + PAGE - 1) & ~(PAGE - 1)
        engine.mem_map(begin, end - begin, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
        engine.mem_write(bias + va, b[off:off + filesz])
        perms = ((uc.UC_PROT_READ if flags & 4 else 0) |
                 (uc.UC_PROT_WRITE if flags & 2 else 0) |
                 (uc.UC_PROT_EXEC if flags & 1 else 0))
        maps.append((begin, end - begin, perms))
    if patched:
        engine.mem_write(bias + slot, struct.pack("<Q", bias + addend))
    for begin, size, perms in maps:
        engine.mem_protect(begin, size, perms)

    engine.reg_write(UC_ARM64_REG_X0, bias + slot)
    engine.reg_write(UC_ARM64_REG_X30, SENTINEL)
    trace, faults = [], []
    engine.hook_add(uc.UC_HOOK_CODE, lambda _, addr, size, data: trace.append(addr))

    def invalid(_, access, addr, size, _value, _data):
        faults.append((access, addr, size))
        return False

    engine.hook_add(uc.UC_HOOK_MEM_INVALID, invalid)
    err = None
    try:
        engine.emu_start(bias + FUNCTION, SENTINEL, count=4)
    except uc.UcError as e:
        err = e
    pc = engine.reg_read(UC_ARM64_REG_PC)
    x0, x1 = engine.reg_read(UC_ARM64_REG_X0), engine.reg_read(UC_ARM64_REG_X1)
    if patched:
        check(err is None and not faults and trace == [bias + FUNCTION + i * 4 for i in range(3)]
              and (pc, x0, x1) == (SENTINEL, value, bias + addend), "patched execution mismatch")
    else:
        check(err is not None and err.errno == uc.UC_ERR_READ_UNMAPPED and
              faults == [(uc.UC_MEM_READ_UNMAPPED, 0, 4)] and
              trace == [bias + FUNCTION, bias + FUNCTION + 4] and x1 == 0,
              "unrelocated negative control must fault at null after first load")
    return {"bias": hex(bias), "variant": value, "patched": patched,
            "trace": [hex(p) for p in trace], "pc": hex(pc), "x0": x0, "x1": hex(x1),
            "fault": None if err is None else {"kind": "READ_UNMAPPED", "addr": 0, "width": 4}}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--rebuild", action="store_true", help="rebuild twice and compare ELF bytes")
    p.add_argument("--unicorn", action="store_true", help="run verified fixture code in Unicorn, not natively")
    p.add_argument("--json", action="store_true", help="output execution records")
    a = p.parse_args()
    if a.json and not a.unicorn:
        p.error("--json requires --unicorn")
    files = {v: (ROOT / f"librelative{v}.so").read_bytes() for v in DIGESTS}
    check([i for i, pair in enumerate(zip(files[42], files[99])) if pair[0] != pair[1]] == [PAYLOAD],
          "control ELF must differ at the payload byte only")
    traces = []
    for v, b in files.items():
        inspect(b, v)
        if a.rebuild:
            with tempfile.TemporaryDirectory(prefix="relative-exec-repro-") as temp:
                for n in (1, 2):
                    f = Path(temp) / f"verify-{n}.so"
                    build(f, v)
                    check(f.read_bytes() == b, "nonreproducible ELF")
            rel = subprocess.check_output(["llvm-readelf", "-W", "-r", "-s", str(ROOT / f"librelative{v}.so")],
                                          text=True)
            check(rel.count("R_AARCH64_RELATIVE") == 1 and "read_relocated_u32" in rel and
                  "guest_pointer_slot" in rel, "LLVM metadata mismatch")
        if a.unicorn:
            for bias in BIAS:
                for patched in (True, False):
                    traces.append(oracle(b, v, bias, patched))
        if not a.json:
            print(f"PASS {v}: pinned ELF metadata, deterministic variant"
                  + (", two clean LLVM rebuilds" if a.rebuild else "")
                  + (", two biased executions + two null-pointer-fault controls" if a.unicorn else ""))
    if a.json:
        import unicorn
        print(json.dumps({"unicorn": unicorn.__version__, "cases": traces}, indent=2))


if __name__ == "__main__":
    main()
