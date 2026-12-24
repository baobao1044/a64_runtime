//! Reference-only mixed-width signed quotient and remainder test.
use a64_cpu_reference_checks::{
    guest_cpu::{CpuState, Nzcv, Reg, Reg31Role, Width},
    guest_dbt::step_dbt,
    guest_machine::StepOutcome,
    guest_mem::{GuestMemory, Perms},
};

#[test]
fn signed_division_and_remainder_preserve_both_operand_widths() {
    const CODE: u64 = 0x10000;
    const EXIT: u64 = 0x30000;
    let words = [
        0x1ac1_0c06u32, // SDIV W6, W0, W1
        0x9ac1_0c07,    // SDIV X7, X0, X1
        0x9b01_80e8,    // MSUB X8, X7, X1, X0
        0x1b01_80c0,    // MSUB W0, W6, W1, W0 (overwrites the dividend)
    ];
    let code: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let mut mem = GuestMemory::new();
    mem.map(CODE, code.len(), Perms::READ_EXECUTE, &code).unwrap();
    let reg = |n| Reg::new(n, Reg31Role::Zero).unwrap();
    let mut cpu = CpuState::default();
    cpu.set_pc(CODE).unwrap();
    cpu.set_thread_pointer(0x8100);
    cpu.nzcv = Nzcv { n: true, z: false, c: true, v: false };
    for i in 0u8..31 {
        cpu.write(reg(i), Width::X64, 0xa55a_0000_0000_0000 + u64::from(i));
    }
    cpu.write(Reg::new(31, Reg31Role::StackPointer).unwrap(), Width::X64, 0x4000);
    cpu.write(reg(0), Width::X64, 0xffff_fffe_ffff_ffa9);
    cpu.write(reg(1), Width::X64, 10);
    let mut expect = cpu.clone();

    // W0 is -87 = 10 * (-8) - 7. X0 is -4294967383 = 10 * (-429496738) - 3.
    // Literal full X registers also check that writes to W6 and W0 zero the upper bits.
    let writes = [
        (6, 0x0000_0000_ffff_fff8u64),
        (7, 0xffff_ffff_e666_665e),
        (8, 0xffff_ffff_ffff_fffd),
        (0, 0x0000_0000_ffff_fff9),
    ];
    for (i, (dst, value)) in writes.into_iter().enumerate() {
        assert_eq!(step_dbt(&mut cpu, &mut mem, EXIT).unwrap(), StepOutcome::Continue);
        assert_eq!(cpu.read(reg(dst), Width::X64), value, "instruction {i}, X{dst}");
        expect.write(reg(dst), Width::X64, value);
        expect.set_pc(CODE + (i as u64 + 1) * 4).unwrap();
        assert_eq!(cpu, expect, "complete CPU after instruction {i}");
    }
    let mut actual = [0; 16];
    mem.read(CODE, &mut actual).unwrap();
    assert_eq!(actual.as_slice(), code.as_slice());
}
