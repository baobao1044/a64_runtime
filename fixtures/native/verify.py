"""Check the original countdown.elf independently of the Rust runtime. Optional Unicorn run."""
import argparse
import hashlib
import struct
from pathlib import Path

ENTRY = 0x400000
WORDS = (0xD28000A0, 0xD1000400, 0xB5FFFFE0, 0x9100A800, 0xD65F03C0)
EXPECTED_TRACE = [ENTRY] + [ENTRY + 4, ENTRY + 8] * 5 + [ENTRY + 12, ENTRY + 16]


def check(ok, msg):
    if not ok:
        raise ValueError(msg)


def inspect(file):
    data = file.read_bytes()
    header = struct.unpack_from("<16sHHIQQQIHHHHHH", data)
    ident, kind, machine, version, entry, phoff, _, _, ehsize, phsize, phnum, *_ = header
    check(ident[:7] == b"\x7fELF\x02\x01\x01", "not little-endian ELF64")
    check((kind, machine, version, entry) == (2, 183, 1, ENTRY), "unexpected ELF header")
    check((ehsize, phsize, phnum) == (64, 56, 1), "expected single program header")
    typ, flags, offset, vaddr, _, filesz, memsz, align = struct.unpack_from("<IIQQQQQQ", data, phoff)
    check((typ, flags, vaddr, filesz, memsz, align) == (1, 5, ENTRY, 20, 20, 4096),
          "unexpected LOAD layout")
    check(offset % align == vaddr % align and offset + filesz <= len(data), "invalid mapping")
    code = data[offset:offset + filesz]
    check(struct.unpack("<5I", code) == WORDS, "unexpected instruction sequence")
    print(f"ELF/AArch64 ET_EXEC: entry={entry:#x}, RX LOAD file offset={offset:#x}, size={filesz}")
    print(f"SHA256={hashlib.sha256(data).hexdigest()}")
    return code


def unicorn_verify(code):
    from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_PROT_READ, UC_PROT_EXEC
    from unicorn.arm64_const import UC_ARM64_REG_X0, UC_ARM64_REG_X30, UC_ARM64_REG_PC
    end = ENTRY + 0x100
    for limit, expected_pc, expected_x0 in ((12, ENTRY + 16, 42), (13, end, 42)):
        cpu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        cpu.mem_map(ENTRY, 4096, UC_PROT_READ | UC_PROT_EXEC)
        cpu.mem_write(ENTRY, code)
        cpu.reg_write(UC_ARM64_REG_X0, 0xABCD)
        cpu.reg_write(UC_ARM64_REG_X30, end)
        trace = []
        cpu.hook_add(UC_HOOK_CODE, lambda uc, pc, size, data: trace.append(pc))
        cpu.emu_start(ENTRY, end, count=limit)
        check(trace == EXPECTED_TRACE[:limit], f"PC trace mismatch at budget {limit}")
        check(cpu.reg_read(UC_ARM64_REG_PC) == expected_pc, f"wrong stop PC at budget {limit}")
        check(cpu.reg_read(UC_ARM64_REG_X0) == expected_x0, f"unexpected X0 at budget {limit}")
        print(f"Unicorn: budget={limit}, executed={len(trace)}, PC={expected_pc:#x}, X0={expected_x0}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("file", type=Path, nargs="?", default=Path(__file__).with_name("countdown.elf"))
    parser.add_argument("--unicorn", action="store_true")
    args = parser.parse_args()
    code = inspect(args.file)
    if args.unicorn:
        unicorn_verify(code)