//! Differential tests for the hybrid executor on independently assembled guest images.
//! All stop points count actually retired instructions, not static code offsets.
use a64_runtime::{
    guest_cpu::{CpuState, Reg, Reg31Role, Width},
    guest_hybrid::{HybridReport, run_hybrid},
    guest_machine::{MachineError, run},
    guest_mem::{GuestMemory, Perms},
};

const CODE: u64 = 0x1_0000;
const DATA: u64 = 0x2_0000;
const EXIT: u64 = 0x3_0000;
const INITIAL: [u8; 16] = [0, 0, 0, 0, 0xa1, 0xb2, 0xc3, 0xd4, 0, 0, 0, 0, 0, 0, 0, 0];
const LOOP: &[u8] = include_bytes!("../fixtures/arm_state/loop_stack.bin");
const FLAGS: &[u8] = include_bytes!("../fixtures/arm_state/flags_stack.bin");

fn setup(code: &[u8]) -> (CpuState, GuestMemory) {
    let mut memory = GuestMemory::new();
    memory
        .map(CODE, code.len(), Perms::READ_EXECUTE, code)
        .unwrap();
    memory
        .map(DATA, INITIAL.len(), Perms::READ_WRITE, &INITIAL)
        .unwrap();
    let mut cpu = CpuState::default();
    cpu.set_pc(CODE).unwrap();
    cpu.write(
        Reg::new(31, Reg31Role::StackPointer).unwrap(),
        Width::X64,
        DATA,
    );
    cpu.write(Reg::new(30, Reg31Role::Zero).unwrap(), Width::X64, EXIT);
    (cpu, memory)
}

fn bytes(memory: &GuestMemory) -> [u8; 16] {
    let mut data = [0; 16];
    memory.read(DATA, &mut data).unwrap();
    data
}

fn check_backend(report: HybridReport) {
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    {
        assert!(
            report.native_blocks > 0,
            "all fixture execution fell back: {report:?}"
        );
        assert!(report.native_instructions >= report.native_blocks);
        assert!(
            report.native_instructions < report.instructions,
            "RET must still be interpreted"
        );
    }
    #[cfg(not(all(target_os = "windows", target_arch = "x86_64")))]
    assert_eq!((report.native_blocks, report.native_instructions), (0, 0));
}

fn check_fixture(name: &str, code: &[u8], retired: u64) {
    for budget in 0..=retired + 1 {
        let (mut reference, mut ref_memory) = setup(code);
        let (mut hybrid, mut hybrid_memory) = setup(code);
        let expected = run(&mut reference, &mut ref_memory, EXIT, budget);
        let actual = run_hybrid(&mut hybrid, &mut hybrid_memory, EXIT, budget);
        assert_eq!(
            actual.map(|r| (r.instructions, r.x0)),
            expected.map(|r| (r.instructions, r.x0)),
            "{name}: outcome at budget {budget}"
        );
        if budget < retired {
            assert_eq!(
                actual.unwrap_err(),
                MachineError::BudgetExhausted {
                    retired: budget,
                    pc: reference.pc()
                },
                "{name}: missing prefix checkpoint at budget {budget}"
            );
        } else {
            let report = actual.unwrap();
            assert_eq!(
                report.instructions, retired,
                "{name}: actual instructions retired"
            );
            check_backend(report);
            if budget == retired {
                println!("{name}: {report:?}");
            }
        }
        // CpuState equality covers the private [u64;31], SP, PC, and all NZCV. W views are tested too.
        assert_eq!(
            hybrid, reference,
            "{name}: full CPU state at budget {budget}"
        );
        for n in 0..31 {
            let reg = Reg::new(n, Reg31Role::Zero).unwrap();
            assert_eq!(
                hybrid.read(reg, Width::W32),
                reference.read(reg, Width::W32),
                "{name}: W{n} at budget {budget}"
            );
        }
        assert_eq!(
            bytes(&hybrid_memory),
            bytes(&ref_memory),
            "{name}: RAM at budget {budget}"
        );
    }
}

#[test]
fn llvm_loop_all_budget_cutoffs() {
    check_fixture("loop_stack", LOOP, 18);
}

#[test]
fn llvm_flags_all_budget_cutoffs() {
    check_fixture("flags_stack", FLAGS, 11);
}

#[test]
fn independent_images_at_the_same_guest_pc_use_their_own_code() {
    // Four immutable little-endian MOVZ X0,#imm16; RET images, interleaved at the same guest PC.
    for imm in [42u16, 0x8001, 42, 0x8001] {
        let movz = 0xd2800000u32 | (u32::from(imm) << 5);
        let code: Vec<u8> = [movz, 0xd65f03c0u32]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect();
        let (mut cpu, mut memory) = setup(&code);
        let report = run_hybrid(&mut cpu, &mut memory, EXIT, 2).unwrap();
        assert_eq!(
            (report.x0, report.instructions, cpu.pc()),
            (u64::from(imm), 2, EXIT)
        );
        assert_eq!(bytes(&memory), INITIAL);
        check_backend(report);
    }
}
