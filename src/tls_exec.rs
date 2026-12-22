//! Owned static AArch64 local-exec TLS reader, not an OS loader or thread.
//! TCB and padding are reserved unmapped; only guest TLS data is mapped.

use crate::elf::{ElfError, PF_R, PF_X, inspect_elf64_aarch64};
use crate::elf_tls::{StaticTlsError, StaticTlsTemplate, inspect_static_tls};
use crate::guest_cpu::{CpuState, Reg, Reg31Role, Width};
use crate::guest_loader::{LoadError, map_validated_image};
use crate::guest_machine::{self, MachineError};
use crate::guest_mem::{GuestMemory, MemError, Perms};
use std::fmt;

const ENTRY_BYTES: u64 = 20;
const TEXT_BYTES: u64 = ENTRY_BYTES * 2;
const TP_ALIGN: u64 = 32;
const TCB_PLUS_PAD: u64 = 32;
const FILE_TLS_BYTES: usize = 4;
const MEM_TLS_BYTES: usize = 20;
const PAGE: u64 = 4096;
const RETURN_PC: u64 = 0x7000_0000;
const LEAF_STEPS: u64 = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsLeaf {
    Initialized,
    ZeroFill,
}

impl TlsLeaf {
    fn pc_offset(self) -> u64 {
        match self {
            Self::Initialized => 0,
            Self::ZeroFill => ENTRY_BYTES,
        }
    }

    fn tprel(self) -> u64 {
        match self {
            Self::Initialized => TCB_PLUS_PAD,
            Self::ZeroFill => TCB_PLUS_PAD + 16,
        }
    }

    fn llvm_words(self) -> [u32; 5] {
        [
            0xd53b_d048, // MRS X8, TPIDR_EL0
            0x9140_0108, // ADD X8,X8,#0,LSL#12 (resolved TPREL high)
            match self {
                Self::Initialized => 0x9100_8108, // ADD X8,X8,#32
                Self::ZeroFill => 0x9100_c108,    // ADD X8,X8,#48
            },
            0xb940_0100, // LDR W0, [X8]
            0xd65f_03c0, // RET X30
        ]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TlsExecOutcome {
    pub value: u32,
    pub guest_steps: u64,
    /// Only the checked, numeric guest address read by this leaf.
    pub accessed_addr: u64,
}

#[derive(Debug)]
pub enum TlsExecError {
    Profile(StaticTlsError),
    Elf(ElfError),
    Loader(LoadError),
    Memory(MemError),
    Machine(MachineError),
    Unsupported(&'static str),
}

impl fmt::Display for TlsExecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Profile(e) => e.fmt(f),
            Self::Elf(e) => e.fmt(f),
            Self::Loader(e) => e.fmt(f),
            Self::Memory(e) => e.fmt(f),
            Self::Machine(e) => e.fmt(f),
            Self::Unsupported(reason) => {
                write!(f, "unsupported owned local-exec TLS fixture: {reason}")
            }
        }
    }
}
impl std::error::Error for TlsExecError {}

use TlsExecError::{Machine, Memory, Unsupported as Bad};
type R<T> = Result<T, TlsExecError>;

fn add(a: u64, b: u64) -> R<u64> {
    a.checked_add(b).ok_or(Bad("guest address overflow"))
}

fn host_size(value: u64) -> R<usize> {
    usize::try_from(value).map_err(|_| Bad("guest extent exceeds supported size"))
}

fn validate_owned_template(plan: StaticTlsTemplate<'_>) -> R<()> {
    if plan.template.len() != FILE_TLS_BYTES
        || plan.mem_len != MEM_TLS_BYTES
        || plan.alignment != TP_ALIGN
        || plan.tp_offset != TCB_PLUS_PAD
    {
        return Err(Bad(
            "expected exact template, gap, BSS and alignment for the LLVM fixture",
        ));
    }
    Ok(())
}

fn verify_leaves(bytes: &[u8]) -> R<()> {
    if bytes.len() != TEXT_BYTES as usize {
        return Err(Bad("expected exactly two five-instruction LLVM TLS leaves"));
    }
    for leaf in [TlsLeaf::Initialized, TlsLeaf::ZeroFill] {
        let start = leaf.pc_offset() as usize;
        let words = bytes[start..start + ENTRY_BYTES as usize]
            .as_chunks::<4>()
            .0;
        if !words
            .iter()
            .copied()
            .map(u32::from_le_bytes)
            .eq(leaf.llvm_words())
        {
            return Err(Bad(
                "unexpected MRS/ADD/ADD/LDR/RET bytes or local-exec TP displacement",
            ));
        }
    }
    Ok(())
}

fn install_thread_block(memory: &mut GuestMemory, tp: u64, plan: StaticTlsTemplate<'_>) -> R<()> {
    if tp == 0 || !tp.is_multiple_of(plan.alignment) {
        return Err(Bad("guest TP must be nonzero and aligned to PT_TLS"));
    }
    let len = add(plan.tp_offset, plan.mem_len as u64)?;
    let end = add(tp, len)?;
    let page = tp & !(PAGE - 1);
    let after_page = add(end, PAGE - 1)? & !(PAGE - 1);
    // Reject an ELF region elsewhere on any page touched by this RW block,
    // not merely bytewise collisions with its TCB, padding or template.
    memory
        .ensure_unmapped(page, host_size(after_page - page)?)
        .map_err(Memory)?;

    // Leave the 16-byte conceptual TCB and 16-byte Variant 1 padding
    // unmapped. No TCB/DTV is implemented; the admitted LE code skips it.
    // The template map zero-fills the twelve-byte gap and four-byte .tbss.
    let template_addr = add(tp, plan.tp_offset)?;
    memory
        .map(
            template_addr,
            plan.mem_len,
            Perms::READ_WRITE,
            plan.template,
        )
        .map_err(Memory)?;
    Ok(())
}

fn prepare(bytes: &[u8], tp: u64) -> R<(GuestMemory, u64)> {
    let plan = inspect_static_tls(bytes).map_err(TlsExecError::Profile)?;
    validate_owned_template(plan)?;
    // Both inspections operate on exactly the same immutable input. The
    // TLS inspector proved constrained static metadata before this mapper.
    let image = inspect_elf64_aarch64(bytes).map_err(TlsExecError::Elf)?;
    let mut executable = image.load_segments.iter().filter(|l| l.flags & PF_X != 0);
    let code = executable
        .next()
        .ok_or(Bad("expected one fixture RX code segment"))?;
    if executable.next().is_some()
        || image.entry != plan.entry
        || code.virtual_address != plan.entry
        || code.flags != (PF_R | PF_X)
        || code.file_size != TEXT_BYTES
        || code.memory_size != TEXT_BYTES
    {
        return Err(Bad(
            "entry and both LLVM leaves must occupy the sole exact RX segment",
        ));
    }
    let start = host_size(code.file_offset)?;
    let end = host_size(add(code.file_offset, TEXT_BYTES)?)?;
    verify_leaves(bytes.get(start..end).ok_or(Bad("LLVM code outside ELF"))?)?;
    let mut mapped = map_validated_image(bytes, &image).map_err(TlsExecError::Loader)?;
    install_thread_block(&mut mapped.memory, tp, plan)?;
    Ok((mapped.memory, mapped.entry))
}

fn x(reg: u8) -> Reg {
    Reg::new(reg, Reg31Role::Zero).expect("static guest register")
}

fn run_admitted(
    memory: &mut GuestMemory,
    entry: u64,
    tp: u64,
    leaf: TlsLeaf,
    budget: u64,
) -> R<TlsExecOutcome> {
    let leaf_entry = add(entry, leaf.pc_offset())?;
    let accessed_addr = add(tp, leaf.tprel())?;
    let mut cpu = CpuState::default();
    cpu.set_pc(leaf_entry)
        .map_err(|_| Bad("unaligned TLS reader entry"))?;
    cpu.write(x(0), Width::X64, 0x5432_8765_0000_0000);
    cpu.write(x(8), Width::X64, 0x5432_8765_0000_0001);
    cpu.write(x(30), Width::X64, RETURN_PC);
    cpu.set_thread_pointer(tp);
    let result = guest_machine::run(&mut cpu, memory, RETURN_PC, budget).map_err(Machine)?;
    if result.instructions != LEAF_STEPS
        || cpu.pc() != RETURN_PC
        || cpu.read(x(8), Width::X64) != accessed_addr
        || cpu.thread_pointer() != tp
    {
        return Err(Bad("wrong retired steps, guest TLS address, or return"));
    }
    let value = u32::try_from(result.x0).map_err(|_| Bad("W0 was not zero extended"))?;
    Ok(TlsExecOutcome {
        value,
        guest_steps: result.instructions,
        accessed_addr,
    })
}

/// Set up exactly the owned GNU/Linux AArch64 SysV local-exec profile and
/// execute one admitted LLVM leaf. Each call gets a fresh, non-executable
/// guest TLS block. No userspace ABI startup, OS thread or real TCB/DTV exists.
pub fn run_static_tls(bytes: &[u8], tp: u64, leaf: TlsLeaf, budget: u64) -> R<TlsExecOutcome> {
    if budget > guest_machine::MAX_STEPS {
        return Err(Machine(MachineError::ExcessiveBudget(budget)));
    }
    let (mut memory, entry) = prepare(bytes, tp)?;
    // Only after proven metadata, code and successfully installed memory
    // does the interpreter's trusted setup set TPIDR_EL0.
    run_admitted(&mut memory, entry, tp, leaf, budget)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guest_mem::Access;

    const V42: &[u8] = include_bytes!("../fixtures/arm_pt_tls/tls42.elf");
    const V99: &[u8] = include_bytes!("../fixtures/arm_pt_tls/tls99.elf");
    const A: u64 = 0x1_5000_0040;
    const B: u64 = 0x2_6000_0080;

    #[test]
    fn real_tls_code_reads_both_initializers_and_zero_suffix_at_two_thread_pointers() {
        for (bytes, value) in [(V42, 42), (V99, 99)] {
            for tp in [A, B] {
                assert_eq!(
                    run_static_tls(bytes, tp, TlsLeaf::Initialized, 5).unwrap(),
                    TlsExecOutcome {
                        value,
                        guest_steps: 5,
                        accessed_addr: tp + 32
                    }
                );
                assert_eq!(
                    run_static_tls(bytes, tp, TlsLeaf::ZeroFill, 5).unwrap(),
                    TlsExecOutcome {
                        value: 0,
                        guest_steps: 5,
                        accessed_addr: tp + 48
                    }
                );
            }
        }
    }

    #[test]
    fn equal_numeric_tps_still_use_separate_guest_memory_instances() {
        let (mut a, e1) = prepare(V42, A).unwrap();
        let (mut b, e2) = prepare(V42, A).unwrap();
        let mut old = [0xff; 20];
        a.read(A + 32, &mut old).unwrap();
        assert_eq!(a.ensure_unmapped(A, 32), Ok(()));
        assert_eq!(old[..4], 42u32.to_le_bytes());
        assert_eq!(old[4..], [0; 16]);
        assert_eq!(
            a.fetch_u32(A + 32),
            Err(MemError::PermissionDenied {
                address: A + 32,
                access: Access::Execute,
            })
        );
        a.write_u32(A + 48, 17).unwrap();
        assert_eq!(
            run_admitted(&mut a, e1, A, TlsLeaf::ZeroFill, 5)
                .unwrap()
                .value,
            17
        );
        assert_eq!(
            run_admitted(&mut b, e2, A, TlsLeaf::ZeroFill, 5)
                .unwrap()
                .value,
            0
        );
        let template_va = 0x440000;
        assert_eq!(a.read_u32(template_va + 16), Ok(0));
    }

    #[test]
    fn both_llvm_readers_require_the_fifth_instruction() {
        for leaf in [TlsLeaf::Initialized, TlsLeaf::ZeroFill] {
            for budget in 0..5 {
                let error = run_static_tls(V42, A, leaf, budget).unwrap_err();
                assert!(
                    matches!(error, Machine(MachineError::BudgetExhausted { retired, pc })
                    if retired==budget && pc==0x430000+leaf.pc_offset()+4*budget),
                    "{error:?}"
                );
            }
        }
    }

    #[test]
    fn isolated_negative_control_faults_at_ldr_without_a_matching_thread_block() {
        let (mut memory, entry) = prepare(V42, A).unwrap();
        let error = run_admitted(&mut memory, entry, B, TlsLeaf::Initialized, 5).unwrap_err();
        assert!(
            matches!(error, Machine(MachineError::Memory {
            pc, error: MemError::Unmapped { address },
        }) if pc==0x43000c && address==B+32),
            "{error:?}"
        );
    }

    #[test]
    fn wrapping_and_overlapping_thread_blocks_are_rejected_before_install() {
        for bad in [0, A + 1, u64::MAX - 31] {
            assert!(matches!(
                run_static_tls(V42, bad, TlsLeaf::Initialized, 5),
                Err(Bad(_))
            ));
        }
        for bad in [0x430000, 0x430040, 0x440000, 0x440040] {
            assert!(matches!(
                run_static_tls(V42, bad, TlsLeaf::Initialized, 5),
                Err(Memory(MemError::Overlap))
            ));
        }
    }

    #[test]
    fn selecting_one_leaf_does_not_relax_verification_of_the_other() {
        let mut invalid = V42.to_vec();
        invalid[0x101c..0x1020].copy_from_slice(&0x9100_8108_u32.to_le_bytes());
        assert!(matches!(
            run_static_tls(&invalid, A, TlsLeaf::Initialized, 0),
            Err(Bad(_))
        ));
    }
}

#[cfg(test)]
#[path = "../fixtures/arm_tls_contexts/owned_tls_contexts.rs"]
mod owned_tls_contexts;
