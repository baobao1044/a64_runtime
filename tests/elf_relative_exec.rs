//! The owned LLVM fixtures read an initialized u32 via a relocated guest pointer.
//! Only the bounded guest interpreter runs these instructions, never a host loader.
use a64_runtime::{
    elf_symbols::find_export,
    guest_machine::MachineError,
    relative_exec::{RelativeExecError, run_relative_u32},
};

const LIB42: &[u8] = include_bytes!("../fixtures/relative_exec/librelative42.so");
const LIB99: &[u8] = include_bytes!("../fixtures/relative_exec/librelative99.so");
const ENTRY: &str = "read_relocated_u32";
// First two biases match the independently generated Unicorn oracle. The high
// bias additionally detects truncation of the relocated guest pointer.
const BIASES: [u64; 3] = [0x4000_0000, 0x4010_0000, 0x1_4010_0000];
const FIXTURES: [(&[u8], u32); 2] = [(LIB42, 42), (LIB99, 99)];

#[test]
fn executing_the_relocated_load_chain_reads_the_guest_data() {
    for (elf, expected) in FIXTURES {
        for base in BIASES {
            let got = run_relative_u32(elf, base, 3).unwrap();
            assert_eq!(got.value, expected, "guest load bias {base:#x}");
            assert_eq!(got.guest_steps, 3, "guest load bias {base:#x}");
        }
    }
}

#[test]
fn two_steps_reach_the_return_but_do_not_execute_it() {
    for (elf, expected) in FIXTURES {
        for base in BIASES {
            let entry = base + find_export(elf, ENTRY).unwrap().value;
            let stopped = run_relative_u32(elf, base, 2).unwrap_err();
            assert!(
                matches!(
                    stopped,
                    RelativeExecError::Machine(MachineError::BudgetExhausted {
                        retired: 2,
                        pc,
                    }) if pc == entry + 8
                ),
                "expected {expected}, guest bias {base:#x}: {stopped:?}",
            );
        }
    }
}
