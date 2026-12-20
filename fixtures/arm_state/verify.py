"""Verify our two AArch64 examples using LLVM and Unicorn, independent of the Rust engine."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

from tempfile import TemporaryDirectory

import unicorn as uc
from unicorn import arm64_const as arm

ROOT = Path(__file__).resolve().parent
CODE, DATA, EXIT = 0x10000, 0x20000, 0x30000
INITIAL = bytes.fromhex("00000000a1b2c3d40000000000000000")
CASES = {
    "loop_stack": (
        18, {0: 0xd4c3b2a10000000a, 1: 0, 2: 7, 3: 10}, 0x60000000,
        "0a000000a1b2c3d40700000000000000",
        [0,4,8,12,16,20,24,28,32,24,28,32,24,28,32,36,40,44]),
    "flags_stack": (
        11, {4: 0x80000000, 5: 0x7fffffff, 6: 0x80000000, 7: 0x80000000, 8: 7},
        0x90000000, "00000000a1b2c3d40000008000000000", list(range(0, 44, 4))),
}
REGS = [getattr(arm, f"UC_ARM64_REG_X{i}") for i in range(31)]

def assemble(name, tmp):
    obj, binary = tmp / (name + ".o"), tmp / (name + ".bin")
    subprocess.run(["llvm-mc", "-triple=aarch64-none-elf", "-filetype=obj", "-o", str(obj),
                    str(ROOT / (name + ".S"))], check=True)
    subprocess.run(["llvm-objcopy", "-O", "binary", "--only-section=.text", str(obj),
                    str(binary)], check=True)
    return binary.read_bytes()

def run(binary, budget):
    cpu = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
    cpu.mem_map(CODE, 0x1000, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
    cpu.mem_map(DATA, 0x1000, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
    cpu.mem_map(EXIT, 0x1000, uc.UC_PROT_EXEC)
    cpu.mem_write(CODE, binary)
    cpu.mem_write(DATA, INITIAL)
    for reg in REGS:
        cpu.reg_write(reg, 0)
    cpu.reg_write(REGS[30], EXIT)
    cpu.reg_write(arm.UC_ARM64_REG_SP, DATA)
    cpu.reg_write(arm.UC_ARM64_REG_NZCV, 0)
    trace = []
    def log(cpu, addr, size, _):
        if size != 4:
            raise RuntimeError(f"unexpected instruction width {size}")
        trace.append((addr - CODE, cpu.reg_read(arm.UC_ARM64_REG_NZCV)))
    cpu.hook_add(uc.UC_HOOK_CODE, log)
    cpu.emu_start(CODE, EXIT, count=budget)
    return (cpu.reg_read(arm.UC_ARM64_REG_PC), cpu.reg_read(arm.UC_ARM64_REG_SP),
            [cpu.reg_read(reg) for reg in REGS], cpu.reg_read(arm.UC_ARM64_REG_NZCV),
            bytes(cpu.mem_read(DATA, len(INITIAL))).hex(), trace)

def verify(actual, wanted, label):
    if actual != wanted:
        raise SystemExit(f"{label}: got {actual!r}, expected {wanted!r}")

def output_file(path, data, write):
    if write:
        path.write_bytes(data)
    else:
        verify(path.read_bytes(), data, f"{path.name}: rebuild differs")

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="regenerate repository binaries and oracle.json")
    write = parser.parse_args().write
    expected = {"entry": hex(CODE), "initial_sp": hex(DATA), "initial_lr": hex(EXIT),
                "initial_nzcv": "0x0", "other_initial_x_registers": "0x0",
                "memory_start": hex(DATA), "memory_initial": INITIAL.hex(), "cases": {}}
    with TemporaryDirectory() as work:
        for name, (budget, want_regs, want_flags, want_data, want_trace) in CASES.items():
            code = assemble(name, Path(work))
            pc, sp, xs, flags, data, trace = run(code, budget)
            short_pc = run(code, budget - 1)[0]
            want = [want_regs.get(i, 0) for i in range(31)]
            want[30] = EXIT
            verify((pc, sp, xs, flags, data, [row[0] for row in trace], short_pc),
                   (EXIT, DATA, want, want_flags, want_data, want_trace, CODE + len(code) - 4), name)
            if name == "flags_stack":
                verify(trace[4][1], 0x30000000, "signed underflow: C=1,V=1")
                verify(trace[7][1], 0x90000000, "signed overflow: N=1,V=1")
            output_file(ROOT / (name + ".bin"), code, write)
            expected["cases"][name] = {
                "code_bytes": len(code), "sha256": hashlib.sha256(code).hexdigest(),
                "retired_including_ret": len(trace), "pc_after_ret": hex(pc), "pc_one_short": hex(short_pc),
                "sp_final": hex(sp), "x_final": {f"x{i}": hex(x) for i, x in enumerate(xs)},
                "nzcv_final": hex(flags), "memory_final": data, "trace_offsets": [r[0] for r in trace],
                "nzcv_before_instruction": [hex(r[1]) for r in trace]}
            print(f"{name}: {len(code)} bytes, {len(trace)} instructions, nzcv={flags:#010x}, mem={data}")
    output_file(ROOT / "oracle.json", (json.dumps(expected, indent=2) + "\n").encode(), write)
    rows = [["name", "retired", "pc", "sp", "nzcv", "datahex"] + [f"x{i}" for i in range(31)]]
    for name, case in expected["cases"].items():
        rows.append([name, str(case["retired_including_ret"])] +
                    [case[k][2:] for k in ("pc_after_ret", "sp_final", "nzcv_final")] +
                    [case["memory_final"]] + [x[2:] for x in case["x_final"].values()])
    output_file(ROOT / "oracle.tsv", ("\n".join("\t".join(row) for row in rows) + "\n").encode(), write)
    print(f"PASS: both cases assembled, Unicorn {uc.__version__}, positive and one-short budgets")

if __name__ == "__main__":
    main()
