"""Verify the shipped, first-party void-pointer-free JNI leaf. No Android SDK needed."""
import argparse
import hashlib
from pathlib import Path
import re
import struct
import shutil
import subprocess
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
ARTIFACT = HERE / "libnativefixture.so"
SYMBOL = "Java_com_example_nativefixture_Smoke_nativeAnswer"
EXPECTED = "a6ff1d09c6960763e3f781105cc91fc6f0ec73e6a0277bc143d33f4cb24e4104"
SHA = lambda data: hashlib.sha256(data).hexdigest()


def check(condition, message):
    if not condition:
        raise ValueError(message)


def build_in(directory):
    obj = directory / "smoke.o"
    lib = directory / ARTIFACT.name
    subprocess.run(["llvm-mc", "-triple=aarch64-linux-android", "-filetype=obj",
                    str(HERE / "smoke.S"), "-o", str(obj)], check=True)
    # -m selects ELF, including on Windows where the default can be PE/COFF.
    subprocess.run([shutil.which("ld.lld") or shutil.which("ld.lld.exe") or "ld.lld", "-m", "aarch64linux", "-shared", "--build-id=none",
                    "--hash-style=sysv", "-z", "noexecstack", "-soname", ARTIFACT.name,
                    str(obj), "-o", str(lib)], check=True)
    return lib.read_bytes()


def inspect(data):
    out = subprocess.check_output(["llvm-readelf", "-h", "-l", "-d", "-r",
                                   "--dyn-syms", str(ARTIFACT)], text=True)
    check(b"\x7fELF\x02\x01\x01" == data[:7], "not ELF64 little-endian")
    et, mach = struct.unpack_from("<HH", data, 16)
    check((et, mach) == (3, 183), "not an AArch64 shared object")
    rows = re.findall(r"^\s*\d+:\s+[0-9a-fA-F]+\s+\d+\s+\w+\s+\w+\s+\w+\s+\S+[^\r\n]*", out, re.M)
    check(len(rows) == 2 and rows[0].strip().endswith("UND"), "unexpected dynamic symbols")
    sym = re.search(r"^\s*1:\s+([0-9a-fA-F]+)\s+8\s+FUNC\s+GLOBAL\s+DEFAULT\s+\d+\s+"
                    + SYMBOL + r"[ \t]*$", out, re.M)
    check(sym and "(NEEDED)" not in out and "There are no relocations" in out,
          "unexpected symbols, dependencies or relocations")
    check(f"Library soname: [{ARTIFACT.name}]" in out, "incorrect SONAME")
    value = int(sym.group(1), 16)
    phoff = struct.unpack_from("<Q", data, 32)[0]
    entsize, count = struct.unpack_from("<HH", data, 54)
    segments = []
    for i in range(count):
        typ, flags, off, va, _, fsz, msz, _ = struct.unpack_from("<IIQQQQQQ", data, phoff + i * entsize)
        if typ == 1:
            check(fsz <= msz and off + fsz <= len(data), "bad fixture PT_LOAD")
            segments.append((va, off, fsz, msz, flags))
    matches = [(o+value-v) for v,o,f,m,flags in segments if flags == 5 and v <= value and value+8 <= v+f]
    check(len(matches) == 1, "symbol must fit a unique file-backed RX segment")
    code = data[matches[0]:matches[0]+8]
    check(code == bytes.fromhex("40140011 c0035fd6"), "unexpected A64 leaf")
    return value, segments


def oracle(data, value, segments):
    from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
    from unicorn import UC_PROT_READ as R, UC_PROT_WRITE as W, UC_PROT_EXEC as X
    from unicorn.arm64_const import UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X30, UC_ARM64_REG_PC
    cases = [(37, 42), (1, 6), (0x7fffffff, 0x80000004), (0xfffffffb, 0),
             (0xffffffff, 4), (0xfedcba9800000025, 42)]
    for bias in (0x400000, 0x900000):
        for arg, expected in cases:
            emu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
            for va,off,fsz,msz,flags in segments:
                start, end = (bias+va) & ~4095, (bias+va+msz+4095) & ~4095
                emu.mem_map(start, end-start)
                emu.mem_write(bias+va, data[off:off+fsz])
                emu.mem_protect(start, end-start, (R if flags&4 else 0) | (W if flags&2 else 0) | (X if flags&1 else 0))
            stop = 0x2000000
            emu.mem_map(stop, 4096, R | X)
            # Deliberately unmapped handles: this leaf must not inspect either.
            emu.reg_write(UC_ARM64_REG_X0, 0x33330000)
            emu.reg_write(UC_ARM64_REG_X1, 0x44440000)
            emu.reg_write(UC_ARM64_REG_X2, arg)
            emu.reg_write(UC_ARM64_REG_X30, stop)
            trace, data_access = [], []
            emu.hook_add(UC_HOOK_CODE, lambda uc, a, n, u: trace.append(a))
            emu.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, lambda uc,t,a,s,v,u: data_access.append(a))
            emu.emu_start(bias+value, stop, count=3)
            check(trace == [bias+value, bias+value+4] and not data_access,
                  "unexpected instructions or memory access")
            check(emu.reg_read(UC_ARM64_REG_PC) == stop and emu.reg_read(UC_ARM64_REG_X0) == expected,
                  "bad return PC or result")
    print(f"Unicorn: {len(cases)} vectors x 2 load addresses passed; 37 -> 42; 2 instructions, no data accesses.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rebuild", action="store_true", help="compare two independent scratch builds to each other and the shipped ELF")
    parser.add_argument("--unicorn", action="store_true", help="run full loadable image in Unicorn ARM64 with an AAPCS64 caller")
    args = parser.parse_args()
    data = ARTIFACT.read_bytes()
    check(SHA(data) == EXPECTED, "shipped SHA-256 mismatch")
    value, segments = inspect(data)
    print(f"{len(data)} bytes; SHA-256 {SHA(data)}; {SYMBOL} @ 0x{value:x}.")
    if args.rebuild:
        with TemporaryDirectory() as a, TemporaryDirectory() as b:
            first, second = build_in(Path(a)), build_in(Path(b))
            check(first == second, "rebuilds are not deterministic")
            check(first == data, "deterministic rebuild differs from shipped ELF (see toolchain version in README)")
        print("Two independent rebuilds match each other and the shipped ELF byte-for-byte.")
    if args.unicorn:
        oracle(data, value, segments)


if __name__ == "__main__":
    main()
