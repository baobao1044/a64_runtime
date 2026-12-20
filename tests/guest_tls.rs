use a64_runtime::{
    guest_cpu::{CpuState, Reg, Reg31Role, Width},
    guest_decode::{Instruction, decode},
    guest_loader::map_static_exec,
    guest_machine::{self, MachineError, StepOutcome},
    guest_mem::Perms,
};

const ELF: &[u8] = include_bytes!("../fixtures/arm_tls/tls-read.elf");
const T42: &[u8] = include_bytes!("../fixtures/arm_tls/tls42.bin");
const T99: &[u8] = include_bytes!("../fixtures/arm_tls/tls99.bin");
const A: u64 = 0x1_5000_0040;
const B: u64 = 0x2_6000_0080;
const RETURN: u64 = 0x1000_0000;

fn state(entry: u64, ptr: u64) -> CpuState {
    let mut cpu = CpuState::default();
    cpu.set_pc(entry).unwrap();
    cpu.set_thread_pointer(ptr);
    cpu.write(Reg::new(30, Reg31Role::Zero).unwrap(), Width::X64, RETURN);
    cpu
}

#[test]
fn real_elf_leaf_reads_each_guests_full_tls_pointer() {
    for (left, right, values) in [(T42, T99, [42, 99]), (T99, T42, [99, 42])] {
        let mut image = map_static_exec(ELF).unwrap();
        image.memory.map(A, left.len(), Perms::READ, left).unwrap();
        image
            .memory
            .map(B, right.len(), Perms::READ, right)
            .unwrap();

        let mut a = state(image.entry, A);
        let mut b = state(image.entry, B);
        let x0 = Reg::new(0, Reg31Role::Zero).unwrap();
        assert_eq!(
            guest_machine::step(&mut a, &mut image.memory, RETURN),
            Ok(StepOutcome::Continue)
        );
        assert_eq!(
            guest_machine::step(&mut b, &mut image.memory, RETURN),
            Ok(StepOutcome::Continue)
        );
        assert_eq!([a.read(x0, Width::X64), b.read(x0, Width::X64)], [A, B]);
        let a = guest_machine::run(&mut a, &mut image.memory, RETURN, 2).unwrap();
        let b = guest_machine::run(&mut b, &mut image.memory, RETURN, 2).unwrap();
        assert_eq!([a.x0, b.x0], values);
        assert_eq!([a.instructions, b.instructions], [2, 2]);
    }
}

#[test]
fn a_short_budget_does_not_return_and_unmapped_tls_is_checked_on_load() {
    let mut image = map_static_exec(ELF).unwrap();
    image.memory.map(A, T42.len(), Perms::READ, T42).unwrap();
    let mut short = state(image.entry, A);
    assert_eq!(
        guest_machine::run(&mut short, &mut image.memory, RETURN, 2),
        Err(MachineError::BudgetExhausted {
            retired: 2,
            pc: image.entry + 8
        })
    );
    let mut unknown = state(image.entry, B);
    assert!(matches!(
        guest_machine::run(&mut unknown,&mut image.memory,RETURN,3),
        Err(MachineError::Memory{pc,..}) if pc == image.entry+4
    ));
}

#[test]
fn only_the_owned_guest_read_register_has_an_instruction_encoding() {
    assert!(matches!(
        decode(0xd53b_d05f),
        Ok(Instruction::ReadThreadPointer { rt: 31 })
    ));
    for word in [0xd53b_d060, 0xd538_d080, 0xd51b_d040] {
        assert!(
            decode(word).is_err(),
            "unexpected host or neighboring sysreg support"
        );
    }
}
