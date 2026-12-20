//! Owned three-instruction ELF demo: dereference a relocated guest pointer,
//! load a 32-bit scalar, and return through an unmapped guest sentinel.
//! No host loader, host code generation, stack, imports, or Bionic.

use crate::elf_relative::{RelativeError, plan_relative};
use crate::elf_relative_map::{RelativeMapError, map_relative_image};
use crate::elf_symbols::{SymbolError, find_export};
use crate::guest_cpu::{CpuState, Reg, Reg31Role, Width};
use crate::guest_decode::{self, Instruction, Width as InstructionWidth};
use crate::guest_machine::{self, MachineError};
use crate::guest_mem::{GuestMemory, MemError};
use std::fmt;

const SYMBOL: &str = "read_relocated_u32";
const RETURN_PC: u64 = 0;
pub(crate) const POINTER_READ_STEPS: u64 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelativeExecOutcome {
    pub value: u32,
    pub guest_steps: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelativeExecError {
    Symbol(SymbolError),
    Plan(RelativeError),
    Map(RelativeMapError),
    Memory(MemError),
    Machine(MachineError),
    Unsupported(&'static str),
}
impl fmt::Display for RelativeExecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Symbol(e) => e.fmt(f),
            Self::Plan(e) => e.fmt(f),
            Self::Map(e) => e.fmt(f),
            Self::Memory(e) => e.fmt(f),
            Self::Machine(e) => e.fmt(f),
            Self::Unsupported(reason) => write!(f, "unsupported relative ELF demo: {reason}"),
        }
    }
}
impl std::error::Error for RelativeExecError {}
type R<T> = Result<T, RelativeExecError>;
use RelativeExecError::Unsupported as Bad;

#[derive(Debug)]
pub(crate) enum PointerLeafError {
    Memory(MemError),
    Machine(MachineError),
    Unsupported(&'static str),
}

impl From<PointerLeafError> for RelativeExecError {
    fn from(value: PointerLeafError) -> Self {
        match value {
            PointerLeafError::Memory(e) => Self::Memory(e),
            PointerLeafError::Machine(e) => Self::Machine(e),
            PointerLeafError::Unsupported(reason) => Self::Unsupported(reason),
        }
    }
}

fn verify_leaf(memory: &GuestMemory, entry: u64) -> Result<(), PointerLeafError> {
    use PointerLeafError::Unsupported as Bad;
    let read = |offset: u64| {
        let addr = entry
            .checked_add(offset)
            .ok_or(Bad("code address overflow"))?;
        let word = memory.fetch_u32(addr).map_err(PointerLeafError::Memory)?;
        guest_decode::decode(word).map_err(|_| Bad("invalid fixture opcode"))
    };
    // Admit only LDR Xtmp,[X0]; LDR W0,[Xtmp]; RET X30. Xtmp cannot
    // overwrite LR or reach a register that this demo has not initialized.
    match [read(0)?, read(4)?, read(8)?] {
        [
            Instruction::LoadStoreUimm {
                width: InstructionWidth::X64,
                rt,
                rn: 0,
                offset: 0,
                load: true,
            },
            Instruction::LoadStoreUimm {
                width: InstructionWidth::W32,
                rt: 0,
                rn,
                offset: 0,
                load: true,
            },
            Instruction::Ret { rn: 30 },
        ] if rt == rn && rt <= 17 => Ok(()),
        _ => Err(Bad("expected two guest scalar loads and RET X30")),
    }
}

/// Verify and run the shared three-op guest leaf without exposing host
/// addresses. Both fixture profiles supply the pointer-slot address in X0.
pub(crate) fn run_pointer_read_leaf(
    memory: &mut GuestMemory,
    entry: u64,
    slot_addr: u64,
    budget: u64,
) -> Result<(u32, u64), PointerLeafError> {
    use PointerLeafError::Unsupported as Bad;
    verify_leaf(memory, entry)?;

    // RET to the aligned sentinel exits before fetching there.
    let mut cpu = CpuState::default();
    cpu.set_pc(entry)
        .map_err(|_| Bad("unaligned function entry"))?;
    let reg = |r| Reg::new(r, Reg31Role::Zero).expect("constant A64 register");
    cpu.write(reg(0), Width::X64, slot_addr);
    cpu.write(reg(30), Width::X64, RETURN_PC);
    let report = guest_machine::run(&mut cpu, memory, RETURN_PC, budget)
        .map_err(PointerLeafError::Machine)?;
    if report.instructions != POINTER_READ_STEPS {
        return Err(Bad("unexpected number of retired instructions"));
    }
    let value = u32::try_from(report.x0).map_err(|_| Bad("unexpected high result bits"))?;
    Ok((value, report.instructions))
}

/// For the owned fixture, the only RELA destination is the exported pointer
/// slot; pass that resolved guest address (never a host pointer) in X0.
/// The proof comes from the guest's two loads, not a host-side scalar read.
/// The caller supplies the instruction budget, which includes RET.
pub fn run_relative_u32(bytes: &[u8], base: u64, budget: u64) -> R<RelativeExecOutcome> {
    let export = find_export(bytes, SYMBOL).map_err(RelativeExecError::Symbol)?;
    if export.size != POINTER_READ_STEPS * 4 {
        return Err(Bad("expected a 12-byte function with a recorded size"));
    }
    let entry = base
        .checked_add(export.value)
        .ok_or(Bad("entry address overflow"))?;
    let plans = plan_relative(bytes, base).map_err(RelativeExecError::Plan)?;
    let [slot] = plans.as_slice() else {
        return Err(Bad("expected exactly one relative pointer slot"));
    };
    let mut memory = map_relative_image(bytes, base).map_err(RelativeExecError::Map)?;
    let (value, guest_steps) = run_pointer_read_leaf(&mut memory, entry, slot.addr, budget)?;
    Ok(RelativeExecOutcome { value, guest_steps })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guest_mem::Perms;

    fn verify(words: [u32; 3]) -> Result<(), PointerLeafError> {
        let bytes: Vec<u8> = words.into_iter().flat_map(u32::to_le_bytes).collect();
        let mut mem = GuestMemory::new();
        mem.map(0x1000, bytes.len(), Perms::READ_EXECUTE, &bytes)
            .unwrap();
        verify_leaf(&mem, 0x1000)
    }

    #[test]
    fn admits_only_the_relocated_pointer_read_leaf() {
        const VALID: [u32; 3] = [0xf9400001, 0xb9400020, 0xd65f03c0];
        assert!(verify(VALID).is_ok());
        for (at, word) in [
            (0, 0xf9000001), // STR instead of LDR
            (0, 0xf9400002), // different result register from second load base
            (1, 0xb9400420), // nonzero data offset
            (2, 0xd65f0020), // RET X1 rather than LR
        ] {
            let mut words = VALID;
            words[at] = word;
            assert!(verify(words).is_err());
        }
    }
}
