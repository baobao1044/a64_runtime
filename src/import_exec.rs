//! Owned two-library AArch64 data-import smoke. The guest, not Rust, reads
//! the provider's scalar via a GOT entry. This is not an Android linker
//! or an entry point for arbitrary host or guest programs.

use crate::elf_import::{ImportError, plan_import_pair};
use crate::elf_import_map::{ImportMapError, map_import_pair};
use crate::elf_symbols::{SymbolError, find_export};
use crate::guest_cpu::CpuState;
use crate::guest_decode::{self, Instruction, Width};
use crate::guest_machine::{self, MachineError};
use crate::guest_mem::{GuestMemory, MemError};
use crate::relative_exec::{POINTER_READ_STEPS, PointerLeafError, run_pointer_read_leaf};
use std::fmt;

const LEAF: &str = "read_imported_u32";
const PIC_STEPS: u64 = 4;
const PAGE_OFFSET_MASK: u64 = 0xfff;
const RETURN_PC: u64 = 0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImportExecOutcome {
    pub value: u32,
    pub guest_steps: u64,
}

#[derive(Debug)]
pub enum ImportExecError {
    Symbol(SymbolError),
    Plan(ImportError),
    Map(ImportMapError),
    Memory(MemError),
    Machine(MachineError),
    Unsupported(&'static str),
}

impl fmt::Display for ImportExecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Symbol(e) => e.fmt(f),
            Self::Plan(e) => e.fmt(f),
            Self::Map(e) => e.fmt(f),
            Self::Memory(e) => e.fmt(f),
            Self::Machine(e) => e.fmt(f),
            Self::Unsupported(reason) => write!(f, "unsupported ELF import demo: {reason}"),
        }
    }
}
impl std::error::Error for ImportExecError {}

impl From<PointerLeafError> for ImportExecError {
    fn from(value: PointerLeafError) -> Self {
        match value {
            PointerLeafError::Memory(e) => Self::Memory(e),
            PointerLeafError::Machine(e) => Self::Machine(e),
            PointerLeafError::Unsupported(reason) => Self::Unsupported(reason),
        }
    }
}

struct PreparedImport {
    memory: GuestMemory,
    entry: u64,
    got_addr: u64,
}

fn prepare_import(
    consumer: &[u8],
    consumer_base: u64,
    provider: &[u8],
    provider_base: u64,
    instructions: u64,
    wrong_size: &'static str,
) -> Result<PreparedImport, ImportExecError> {
    use ImportExecError::Unsupported;
    let export = find_export(consumer, LEAF).map_err(ImportExecError::Symbol)?;
    if export.size != instructions * 4 {
        return Err(Unsupported(wrong_size));
    }
    let entry = consumer_base
        .checked_add(export.value)
        .ok_or(Unsupported("entry address overflow"))?;
    let plan = plan_import_pair(consumer, consumer_base, provider, provider_base)
        .map_err(ImportExecError::Plan)?;
    let memory = map_import_pair(consumer, consumer_base, provider, provider_base)
        .map_err(ImportExecError::Map)?;

    // Verify the mapping invariant without reading the scalar on the host.
    let pointer = memory
        .read_u64(plan.got_addr)
        .map_err(ImportExecError::Memory)?;
    if pointer != plan.object_addr {
        return Err(Unsupported(
            "mapped GOT pointer does not match the import plan",
        ));
    }
    Ok(PreparedImport {
        memory,
        entry,
        got_addr: plan.got_addr,
    })
}

/// Map the two owned images into fresh guest memory, verify the exact
/// three-instruction direct leaf, and read the provider's u32 via its
/// relocated guest GOT pointer. The caller's budget includes RET.
pub fn run_imported_u32(
    consumer: &[u8],
    consumer_base: u64,
    provider: &[u8],
    provider_base: u64,
    budget: u64,
) -> Result<ImportExecOutcome, ImportExecError> {
    let PreparedImport {
        mut memory,
        entry,
        got_addr,
    } = prepare_import(
        consumer,
        consumer_base,
        provider,
        provider_base,
        POINTER_READ_STEPS,
        "expected a 12-byte function with a recorded size",
    )?;
    let (value, guest_steps) = run_pointer_read_leaf(&mut memory, entry, got_addr, budget)?;
    Ok(ImportExecOutcome { value, guest_steps })
}

fn verify_pic_leaf(
    memory: &GuestMemory,
    entry: u64,
    expected_got: u64,
) -> Result<(), ImportExecError> {
    use ImportExecError::Unsupported;
    let read = |index| {
        let pc = entry
            .checked_add(index)
            .ok_or(Unsupported("PIC code address overflow"))?;
        let word = memory.fetch_u32(pc).map_err(ImportExecError::Memory)?;
        guest_decode::decode(word).map_err(|_| Unsupported("invalid PIC fixture opcode"))
    };
    let [
        Instruction::Adrp {
            rd: 1,
            offset: page_delta,
        },
        Instruction::LoadStoreUimm {
            width: Width::X64,
            rt: 1,
            rn: 1,
            offset: page_offset,
            load: true,
        },
        Instruction::LoadStoreUimm {
            width: Width::W32,
            rt: 0,
            rn: 1,
            offset: 0,
            load: true,
        },
        Instruction::Ret { rn: 30 },
    ] = [read(0)?, read(4)?, read(8)?, read(12)?]
    else {
        return Err(Unsupported(
            "expected ADRP X1, two guest scalar loads, and RET X30",
        ));
    };

    // ADRP's page is based on the address of that instruction. LDR's decoded
    // offset is already byte-scaled; its GOT displacement is within that page.
    // Reject address arithmetic wrapping even though ADRP alone can wrap.
    let got = (entry & !PAGE_OFFSET_MASK)
        .checked_add_signed(page_delta)
        .and_then(|page| page.checked_add(page_offset));
    if page_offset > PAGE_OFFSET_MASK || got != Some(expected_got) {
        return Err(Unsupported(
            "PIC leaf does not address the planned GOT slot",
        ));
    }
    Ok(())
}

/// Run the owned PIC leaf without passing any pointer in a guest register.
/// It computes a GOT slot from its own PC, follows the relocated pointer and
/// reads the scalar. The caller's instruction budget includes RET.
pub fn run_pic_imported_u32(
    consumer: &[u8],
    consumer_base: u64,
    provider: &[u8],
    provider_base: u64,
    budget: u64,
) -> Result<ImportExecOutcome, ImportExecError> {
    use ImportExecError::Unsupported;
    let PreparedImport {
        mut memory,
        entry,
        got_addr,
    } = prepare_import(
        consumer,
        consumer_base,
        provider,
        provider_base,
        PIC_STEPS,
        "expected a 16-byte PIC function with a recorded size",
    )?;
    verify_pic_leaf(&memory, entry, got_addr)?;

    // Fresh CpuState has zero argument registers and LR. Leave them untouched:
    // ADRP, not host-supplied register state, must generate the GOT address.
    let mut cpu = CpuState::default();
    cpu.set_pc(entry)
        .map_err(|_| Unsupported("unaligned function entry"))?;
    let report = guest_machine::run(&mut cpu, &mut memory, RETURN_PC, budget)
        .map_err(ImportExecError::Machine)?;
    if report.instructions != PIC_STEPS {
        return Err(Unsupported("unexpected number of retired instructions"));
    }
    let value = u32::try_from(report.x0).map_err(|_| Unsupported("unexpected high result bits"))?;
    Ok(ImportExecOutcome {
        value,
        guest_steps: report.instructions,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONSUMER: &[u8] = include_bytes!("../fixtures/arm_import/libconsumer.so");
    const PROVIDER_42: &[u8] = include_bytes!("../fixtures/arm_import/libprovider42.so");
    const PROVIDER_99: &[u8] = include_bytes!("../fixtures/arm_import/libprovider99.so");
    const BIASES: [(u64, u64); 2] = [(0x4000_0000, 0x4010_0000), (0x4030_0000, 0x4020_0000)];

    const PIC_CONSUMER: &[u8] = include_bytes!("../fixtures/arm_pic_import/libconsumer.so");

    #[test]
    fn pic_guest_starts_without_got_argument_and_reads_both_providers() {
        for (consumer_base, provider_base) in BIASES {
            for (provider, expected) in [(PROVIDER_42, 42), (PROVIDER_99, 99)] {
                let outcome =
                    run_pic_imported_u32(PIC_CONSUMER, consumer_base, provider, provider_base, 4)
                        .unwrap();
                assert_eq!(
                    outcome,
                    ImportExecOutcome {
                        value: expected,
                        guest_steps: 4
                    }
                );
            }
        }
    }

    #[test]
    fn pic_budget_stops_before_ret_and_profiles_are_not_interchangeable() {
        // Exact PIC instruction address independently recorded by LLVM.
        const PIC_RET: u64 = 0x1_0264;
        for (consumer_base, provider_base) in BIASES {
            for provider in [PROVIDER_42, PROVIDER_99] {
                let result =
                    run_pic_imported_u32(PIC_CONSUMER, consumer_base, provider, provider_base, 3);
                assert!(
                    matches!(
                        result,
                        Err(ImportExecError::Machine(MachineError::BudgetExhausted {
                            retired: 3, pc
                        })) if pc == consumer_base + PIC_RET
                    ),
                    "{result:?}"
                );
            }
        }
        let (cb, pb) = BIASES[0];
        assert!(matches!(
            run_pic_imported_u32(CONSUMER, cb, PROVIDER_42, pb, 4),
            Err(ImportExecError::Unsupported(_))
        ));
        assert!(matches!(
            run_imported_u32(PIC_CONSUMER, cb, PROVIDER_42, pb, 4),
            Err(ImportExecError::Unsupported(_))
        ));
    }

    #[test]
    fn pic_address_verifier_checks_the_actual_target_slot() {
        let (cb, pb) = BIASES[0];
        let PreparedImport {
            memory,
            entry,
            got_addr,
        } = prepare_import(PIC_CONSUMER, cb, PROVIDER_42, pb, 4, "PIC fixture").unwrap();
        assert!(verify_pic_leaf(&memory, entry, got_addr).is_ok());
        assert!(matches!(
            verify_pic_leaf(&memory, entry, got_addr + 8),
            Err(ImportExecError::Unsupported(
                "PIC leaf does not address the planned GOT slot"
            ))
        ));
    }

    #[test]
    fn guest_reads_the_value_from_each_provider_across_placements() {
        for (consumer_base, provider_base) in BIASES {
            for (provider, expected) in [(PROVIDER_42, 42), (PROVIDER_99, 99)] {
                let outcome =
                    run_imported_u32(CONSUMER, consumer_base, provider, provider_base, 3).unwrap();
                assert_eq!(
                    outcome,
                    ImportExecOutcome {
                        value: expected,
                        guest_steps: 3
                    }
                );
            }
        }
    }

    #[test]
    fn budget_stops_at_the_real_return_pc_after_two_guest_loads() {
        // This fixture's address is independently recorded by LLVM.
        const BEFORE_RET: u64 = 0x1_0260;
        for (consumer_base, provider_base) in BIASES {
            for provider in [PROVIDER_42, PROVIDER_99] {
                let error = run_imported_u32(CONSUMER, consumer_base, provider, provider_base, 2)
                    .unwrap_err();
                assert!(
                    matches!(
                        error,
                        ImportExecError::Machine(MachineError::BudgetExhausted { retired: 2, pc })
                            if pc == consumer_base + BEFORE_RET
                    ),
                    "{error:?}"
                );
            }
        }
    }
}
