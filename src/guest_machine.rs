//! Bounded A64 integer interpreter. Guest code/data live only in GuestMemory.
//! Memory accesses and PC progression reject address overflow. Data alignment
//! follows GuestMemory policy; system-register-controlled SP alignment checks
//! and exceptions are not modeled.

use crate::guest_cpu::{
    CpuState, InvalidReg, PcError, Reg, Reg31Role, Width, add_flags, sub_flags,
};
use crate::guest_decode::{self, DecodeError, Instruction};
use crate::guest_mem::{GuestMemory, MemError};
use std::fmt;

/// Independent of the caller's input. No guest program can increase its own budget.
pub const MAX_STEPS: u64 = 1_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepOutcome {
    Continue,
    Returned,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunReport {
    /// Number actually retired, including the terminating RET.
    pub instructions: u64,
    pub x0: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MachineError {
    InvalidSentinel(u64),
    ExcessiveBudget(u64),
    BudgetExhausted { retired: u64, pc: u64 },
    Memory { pc: u64, error: MemError },
    Decode { pc: u64, error: DecodeError },
    InvalidPc { pc: u64, error: PcError },
    InvalidRegister(InvalidReg),
}

impl fmt::Display for MachineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSentinel(s) => write!(f, "unaligned return sentinel {s:#x}"),
            Self::ExcessiveBudget(n) => write!(f, "budget {n} exceeds hard cap {MAX_STEPS}"),
            Self::BudgetExhausted { retired, pc } => write!(
                f,
                "budget exhausted after {retired} instructions at {pc:#x}"
            ),
            Self::Memory { pc, error } => write!(f, "guest memory fault at PC {pc:#x}: {error}"),
            Self::Decode { pc, error } => write!(f, "guest decode at PC {pc:#x}: {error}"),
            Self::InvalidPc { pc, error } => write!(f, "invalid next PC from {pc:#x}: {error:?}"),
            Self::InvalidRegister(r) => write!(f, "invalid register encoding {}", r.0),
        }
    }
}
impl std::error::Error for MachineError {}

fn width(w: guest_decode::Width) -> Width {
    match w {
        guest_decode::Width::W32 => Width::W32,
        guest_decode::Width::X64 => Width::X64,
    }
}
fn reg(n: u8, role: Reg31Role) -> Result<Reg, MachineError> {
    Reg::new(n, role).map_err(MachineError::InvalidRegister)
}
fn validate_sentinel(s: u64) -> Result<(), MachineError> {
    if s & 3 == 0 {
        Ok(())
    } else {
        Err(MachineError::InvalidSentinel(s))
    }
}

/// Retire one instruction. On fault the faulting instruction makes no changes
/// to registers, flags, PC or memory. A branch destination is *fetched* only on
/// the next step. RET to the aligned sentinel is the sole successful stop.
pub fn step(
    cpu: &mut CpuState,
    mem: &mut GuestMemory,
    return_sentinel: u64,
) -> Result<StepOutcome, MachineError> {
    validate_sentinel(return_sentinel)?;
    let pc = cpu.pc();
    let mem_fault = |error| MachineError::Memory { pc, error };
    let pc_fault = |error| MachineError::InvalidPc { pc, error };
    let word = mem.fetch_u32(pc).map_err(mem_fault)?;
    let op = guest_decode::decode(word).map_err(|error| MachineError::Decode { pc, error })?;
    let mut next = cpu.clone();
    let mut outcome = StepOutcome::Continue;
    use Reg31Role::{StackPointer as Sp, Zero as Zr};
    match op {
        Instruction::MovZ {
            width: w,
            rd,
            value,
        } => {
            next.advance_pc(4).map_err(pc_fault)?;
            next.write(reg(rd, Zr)?, width(w), value);
        }
        Instruction::ReadThreadPointer { rt } => {
            next.advance_pc(4).map_err(pc_fault)?;
            next.write(reg(rt, Zr)?, Width::X64, cpu.thread_pointer());
        }
        Instruction::Adrp { rd, offset } => {
            // Compute a 64-bit register value from the *current* PC page.
            // This is arithmetic, not an access: GuestMemory only checks it
            // if a later instruction uses the result as an address.
            let address = (pc & !0xfff).wrapping_add_signed(offset);
            next.advance_pc(4).map_err(pc_fault)?;
            next.write(reg(rd, Zr)?, Width::X64, address);
        }
        Instruction::AddSubImm {
            width: w,
            rd,
            rn,
            imm,
            sub,
            set_flags,
        } => {
            next.advance_pc(4).map_err(pc_fault)?;
            let w = width(w);
            let lhs = cpu.read(reg(rn, Sp)?, w);
            let (value, flags) = if sub {
                sub_flags(w, lhs, imm)
            } else {
                add_flags(w, lhs, imm)
            };
            next.write(reg(rd, if set_flags { Zr } else { Sp })?, w, value);
            if set_flags {
                next.nzcv = flags;
            }
        }
        Instruction::LoadStoreUimm {
            width: w,
            rt,
            rn,
            offset,
            load,
        } => {
            // All fallible CPU/operand checks precede a store; GuestMemory
            // preflights the full range/permissions before changing any byte.
            next.advance_pc(4).map_err(pc_fault)?;
            let w = width(w);
            let base = cpu.read(reg(rn, Sp)?, Width::X64);
            let address = base
                .checked_add(offset)
                .ok_or_else(|| mem_fault(MemError::AddressOverflow))?;
            let r = reg(rt, Zr)?;
            match (load, w) {
                (true, Width::W32) => {
                    next.write(r, w, u64::from(mem.read_u32(address).map_err(mem_fault)?))
                }
                (true, Width::X64) => next.write(r, w, mem.read_u64(address).map_err(mem_fault)?),
                (false, Width::W32) => mem
                    .write_u32(address, cpu.read(r, w) as u32)
                    .map_err(mem_fault)?,
                (false, Width::X64) => mem.write_u64(address, cpu.read(r, w)).map_err(mem_fault)?,
            }
        }
        Instruction::Cbnz {
            width: w,
            rt,
            offset,
            nonzero,
        } => {
            let taken = (cpu.read(reg(rt, Zr)?, width(w)) != 0) == nonzero;
            next.advance_pc(if taken { offset } else { 4 })
                .map_err(pc_fault)?;
        }
        Instruction::Bl { offset } => {
            let link = pc
                .checked_add(4)
                .ok_or_else(|| pc_fault(PcError::AddressOverflow))?;
            next.advance_pc(offset).map_err(pc_fault)?;
            next.write(reg(30, Zr)?, Width::X64, link);
        }
        Instruction::Br { rn } => {
            // Ordinary register branch leaves LR intact. Like other branches,
            // it does not fetch the target or interpret it as a return sentinel.
            let target = cpu.read(reg(rn, Zr)?, Width::X64);
            next.set_pc(target).map_err(pc_fault)?;
        }
        Instruction::Blr { rn } => {
            // Read the old target first: BLR X30 must use the incoming LR.
            // Register 31 in this form is XZR, never the stack pointer.
            let target = cpu.read(reg(rn, Zr)?, Width::X64);
            let link = pc
                .checked_add(4)
                .ok_or_else(|| pc_fault(PcError::AddressOverflow))?;
            next.set_pc(target).map_err(pc_fault)?;
            next.write(reg(30, Zr)?, Width::X64, link);
        }
        Instruction::Ret { rn } => {
            let target = cpu.read(reg(rn, Zr)?, Width::X64);
            next.set_pc(target).map_err(pc_fault)?;
            if target == return_sentinel {
                outcome = StepOutcome::Returned;
            }
        }
    }
    *cpu = next;
    Ok(outcome)
}

/// Run from the current CPU state. On budget exhaustion the already retired
/// prefix is preserved; the same CPU/memory may resume with a new budget.
pub fn run(
    cpu: &mut CpuState,
    mem: &mut GuestMemory,
    return_sentinel: u64,
    budget: u64,
) -> Result<RunReport, MachineError> {
    validate_sentinel(return_sentinel)?;
    if budget > MAX_STEPS {
        return Err(MachineError::ExcessiveBudget(budget));
    }
    let x0 = reg(0, Reg31Role::Zero)?;
    for retired in 1..=budget {
        if step(cpu, mem, return_sentinel)? == StepOutcome::Returned {
            return Ok(RunReport {
                instructions: retired,
                x0: cpu.read(x0, Width::X64),
            });
        }
    }
    Err(MachineError::BudgetExhausted {
        retired: budget,
        pc: cpu.pc(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guest_cpu::Nzcv;
    use crate::guest_mem::{Access, Perms};

    const CODE: u64 = 0x1000;
    const DATA: u64 = 0x2000;
    const EXIT: u64 = 0x8000;
    const RET_LR: u32 = 0xd65f03c0;
    fn x(i: u8) -> Reg {
        Reg::new(i, Reg31Role::Zero).unwrap()
    }
    fn sp() -> Reg {
        Reg::new(31, Reg31Role::StackPointer).unwrap()
    }
    fn start(words: &[u32]) -> (CpuState, GuestMemory) {
        let mut cpu = CpuState::default();
        cpu.set_pc(CODE).unwrap();
        cpu.write(x(30), Width::X64, EXIT);
        let bytes: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        let mut mem = GuestMemory::new();
        mem.map(CODE, bytes.len(), Perms::EXECUTE, &bytes).unwrap();
        (cpu, mem)
    }

    #[test]
    fn countdown_and_resume_at_budget_boundary() {
        // MOVZ X1,#3; MOVZ X0,#0; loop: ADD X0,X0,#2; SUBS X1,X1,#1; CBNZ X1,loop; RET
        let (mut c, mut m) = start(&[
            0xd2800061, 0xd2800000, 0x91000800, 0xf1000421, 0xb5ffffc1, RET_LR,
        ]);
        assert_eq!(
            run(&mut c, &mut m, EXIT, 11),
            Err(MachineError::BudgetExhausted {
                retired: 11,
                pc: CODE + 20
            })
        );
        assert_eq!(c.read(x(0), Width::X64), 6);
        assert_eq!(
            c.nzcv,
            Nzcv {
                n: false,
                z: true,
                c: true,
                v: false
            }
        );
        assert_eq!(
            run(&mut c, &mut m, EXIT, 1),
            Ok(RunReport {
                instructions: 1,
                x0: 6
            })
        );
        assert_eq!(c.pc(), EXIT);
    }
    #[test]
    fn word_registers_flags_and_stack_pointer_have_distinct_roles() {
        // ADDS W2,W0,#1; SUBS WZR,W2,#1; ADD WSP,WSP,#16; SUBS XZR,SP,#16; MOVZ XZR,#1
        let (mut c, mut m) = start(&[
            0x31000402, 0x7100045f, 0x110043ff, 0xf10043ff, 0xd280003f, RET_LR,
        ]);
        c.write(x(0), Width::X64, 0xaaaa_aaaa_7fff_ffff);
        c.write(sp(), Width::X64, 0x1111_0000_0000);
        step(&mut c, &mut m, EXIT).unwrap();
        assert_eq!(c.read(x(2), Width::X64), 0x8000_0000);
        assert_eq!(
            c.nzcv,
            Nzcv {
                n: true,
                z: false,
                c: false,
                v: true
            }
        );
        step(&mut c, &mut m, EXIT).unwrap();
        assert_eq!(
            c.nzcv,
            Nzcv {
                n: false,
                z: false,
                c: true,
                v: true
            }
        );
        assert_eq!(c.read(sp(), Width::X64), 0x1111_0000_0000);
        step(&mut c, &mut m, EXIT).unwrap();
        assert_eq!(c.read(sp(), Width::X64), 16);
        assert!(c.nzcv.v); // plain ADD did not alter flags
        step(&mut c, &mut m, EXIT).unwrap();
        assert_eq!(
            c.nzcv,
            Nzcv {
                n: false,
                z: true,
                c: true,
                v: false
            }
        );
        step(&mut c, &mut m, EXIT).unwrap();
        assert_eq!(c.read(sp(), Width::X64), 16);
    }
    #[test]
    fn adrp_uses_the_current_page_and_preserves_sp_and_flags() {
        // llvm-mc: ADRP X5,#4096; ADRP X6,#-4096; ADRP XZR,#8192.
        let (mut c, mut m) = start(&[RET_LR]);
        let start = CODE + 0xffc;
        let code = [0xb000_0005u32, 0xf0ff_ffe6, 0xd000_001f];
        let bytes: Vec<_> = code.into_iter().flat_map(u32::to_le_bytes).collect();
        m.map(start, bytes.len(), Perms::EXECUTE, &bytes).unwrap();
        c.set_pc(start).unwrap();
        c.write(sp(), Width::X64, DATA + 48);
        c.nzcv.n = true;
        c.nzcv.c = true;
        let flags = c.nzcv;

        assert_eq!(step(&mut c, &mut m, EXIT), Ok(StepOutcome::Continue));
        assert_eq!(c.pc(), CODE + 0x1000);
        assert_eq!(c.read(x(5), Width::X64), CODE + 0x1000);
        assert_eq!(step(&mut c, &mut m, EXIT), Ok(StepOutcome::Continue));
        assert_eq!(c.read(x(6), Width::X64), CODE);
        let mut expected = c.clone();
        expected.advance_pc(4).unwrap();
        assert_eq!(step(&mut c, &mut m, EXIT), Ok(StepOutcome::Continue));
        assert_eq!(c, expected); // XZR discards the value without writing SP.
        assert_eq!(c.read(sp(), Width::X64), DATA + 48);
        assert_eq!(c.nzcv, flags);
    }
    #[test]
    fn adrp_wraps_its_value_but_the_later_load_checks_guest_memory() {
        // llvm-mc: ADRP X7,#-8192; LDR W0,[X7].
        let (mut c, mut m) = start(&[0xd0ff_ffe7, 0xb940_00e0]);
        assert_eq!(step(&mut c, &mut m, EXIT), Ok(StepOutcome::Continue));
        let address = 0xffff_ffff_ffff_f000;
        assert_eq!(c.read(x(7), Width::X64), address);
        assert_eq!(c.pc(), CODE + 4);
        let before = c.clone();
        assert_eq!(
            step(&mut c, &mut m, EXIT),
            Err(MachineError::Memory {
                pc: CODE + 4,
                error: MemError::Unmapped { address },
            })
        );
        assert_eq!(c, before);
    }
    #[test]
    fn cbz_uses_selected_width_and_current_pc_and_xzr() {
        // CBZ W3,+8; MOVZ X0,#1; CBZ XZR,+8; MOVZ X0,#2; RET
        let (mut c, mut m) = start(&[0x34000043, 0xd2800020, 0xb400005f, 0xd2800040, RET_LR]);
        c.write(x(3), Width::X64, 1 << 32);
        c.write(sp(), Width::X64, 0x100);
        assert_eq!(
            run(&mut c, &mut m, EXIT, 3),
            Ok(RunReport {
                instructions: 3,
                x0: 0
            })
        );
    }
    #[test]
    fn ldr_str_width_scale_and_zero_register() {
        // STR X0,[SP,#8]; LDR W2,[SP,#12]; STR WZR,[SP,#8]; LDR XZR,[SP,#8]; RET
        let (mut c, mut m) = start(&[0xf90007e0, 0xb9400fe2, 0xb9000bff, 0xf94007ff, RET_LR]);
        m.map(DATA, 16, Perms::READ_WRITE, &[0x55; 16]).unwrap();
        c.write(x(0), Width::X64, 0xdead_beef_1234_5678);
        c.write(x(2), Width::X64, u64::MAX);
        c.write(sp(), Width::X64, DATA);
        assert_eq!(run(&mut c, &mut m, EXIT, 5).unwrap().instructions, 5);
        assert_eq!(c.read(x(2), Width::X64), 0xdead_beef);
        assert_eq!(m.read_u64(DATA).unwrap(), 0x5555555555555555);
        assert_eq!(m.read_u64(DATA + 8).unwrap(), 0xdeadbeef00000000);
        assert_eq!(c.read(sp(), Width::X64), DATA);
    }
    #[test]
    fn failing_access_retains_all_registers_and_all_bytes() {
        // A partly valid STR X0,[X1] must not modify its writable first four bytes.
        let (mut c, mut m) = start(&[0xf9000020, 0xf940003f]);
        c.write(x(0), Width::X64, 0);
        c.write(x(1), Width::X64, DATA);
        c.nzcv.n = true;
        m.map(DATA, 4, Perms::READ_WRITE, &[0xcc; 4]).unwrap();
        m.map(DATA + 4, 4, Perms::READ, &[0xcc; 4]).unwrap();
        let before = c.clone();
        assert_eq!(
            step(&mut c, &mut m, EXIT),
            Err(MachineError::Memory {
                pc: CODE,
                error: MemError::PermissionDenied {
                    address: DATA + 4,
                    access: Access::Write
                }
            })
        );
        assert_eq!(c, before);
        assert_eq!(m.read_u64(DATA).unwrap(), 0xcccccccccccccccc);
        // LDR XZR,[X1] still checks access despite discarding the value.
        c.set_pc(CODE + 4).unwrap();
        c.write(x(1), Width::X64, DATA + 8);
        let before = c.clone();
        assert!(matches!(
            step(&mut c, &mut m, EXIT),
            Err(MachineError::Memory {
                error: MemError::Unmapped { .. },
                ..
            })
        ));
        assert_eq!(c, before);
    }
    #[test]
    fn address_overflow_and_decode_fault_are_precise() {
        let (mut c, mut m) = start(&[0xf9400420, 0xffff_ffff]); // LDR X0,[X1,#8]
        c.write(x(1), Width::X64, u64::MAX - 3);
        let before = c.clone();
        assert_eq!(
            step(&mut c, &mut m, EXIT),
            Err(MachineError::Memory {
                pc: CODE,
                error: MemError::AddressOverflow
            })
        );
        assert_eq!(c, before);
        c.set_pc(CODE + 4).unwrap();
        let before = c.clone();
        assert!(matches!(step(&mut c,&mut m,EXIT),Err(MachineError::Decode{pc,..}) if pc==CODE+4));
        assert_eq!(c, before);
    }
    #[test]
    fn bl_calls_through_a_br_stub_without_changing_its_return_address() {
        // BL +8; RET X17; BR X16; ADD X0,X0,#1; RET X30. A PLT-shaped
        // stub forwards to the target without replacing the caller's LR.
        let (mut c, mut m) = start(&[0x9400_0002, 0xd65f_0220, 0xd61f_0200, 0x9100_0400, RET_LR]);
        c.write(x(0), Width::X64, 41);
        c.write(x(16), Width::X64, CODE + 12);
        c.write(x(17), Width::X64, EXIT);
        assert_eq!(
            run(&mut c, &mut m, EXIT, 4),
            Err(MachineError::BudgetExhausted {
                retired: 4,
                pc: CODE + 4,
            })
        );
        assert_eq!(c.read(x(30), Width::X64), CODE + 4);
        assert_eq!(
            run(&mut c, &mut m, EXIT, 1),
            Ok(RunReport {
                instructions: 1,
                x0: 42
            })
        );
        assert_eq!(c.pc(), EXIT);
    }

    #[test]
    fn bl_uses_pre_step_pc_for_negative_targets_and_faults_atomically() {
        let (mut c, mut m) = start(&[RET_LR, 0x97ff_f800, 0x97ff_fffe]); // BL #-8192; BL #-8
        c.set_pc(CODE + 8).unwrap();
        assert_eq!(step(&mut c, &mut m, CODE), Ok(StepOutcome::Continue));
        assert_eq!(c.pc(), CODE);
        assert_eq!(c.read(x(30), Width::X64), CODE + 12);

        c.set_pc(CODE + 4).unwrap();
        let before = c.clone();
        assert_eq!(
            step(&mut c, &mut m, EXIT),
            Err(MachineError::InvalidPc {
                pc: CODE + 4,
                error: PcError::AddressOverflow,
            })
        );
        assert_eq!(c, before); // The failed branch did not publish a new LR.
    }

    #[test]
    fn br_xzr_neither_writes_lr_nor_returns_and_defers_target_fetch() {
        let (mut c, mut m) = start(&[0xd61f_03e0, 0xd61f_03c0]); // BR XZR; BR X30
        c.write(sp(), Width::X64, DATA);
        assert_eq!(step(&mut c, &mut m, 0), Ok(StepOutcome::Continue));
        assert_eq!(c.pc(), 0);
        assert_eq!(c.read(sp(), Width::X64), DATA);
        assert_eq!(c.read(x(30), Width::X64), EXIT);
        assert_eq!(
            step(&mut c, &mut m, 0),
            Err(MachineError::Memory {
                pc: 0,
                error: MemError::Unmapped { address: 0 },
            })
        );

        c.set_pc(CODE + 4).unwrap();
        c.write(x(30), Width::X64, EXIT + 1);
        let before = c.clone();
        assert_eq!(
            step(&mut c, &mut m, EXIT),
            Err(MachineError::InvalidPc {
                pc: CODE + 4,
                error: PcError::Unaligned(EXIT + 1),
            })
        );
        assert_eq!(c, before);
    }

    #[test]
    fn blr_calls_and_returns_with_exact_budget_and_preserves_retired_prefix() {
        // LLVM A64: BLR X16; RET X17; ADD X0,X0,#1; RET X30.
        let program = [0xd63f0200, 0xd65f0220, 0x91000400, RET_LR];
        let (mut c, mut m) = start(&program);
        c.write(x(16), Width::X64, CODE + 8);
        c.write(x(17), Width::X64, EXIT);
        c.write(x(0), Width::X64, 41);
        let initial = c.clone();
        assert_eq!(
            run(&mut c, &mut m, EXIT, 3),
            Err(MachineError::BudgetExhausted {
                retired: 3,
                pc: CODE + 4
            })
        );
        assert_eq!(c.read(x(30), Width::X64), CODE + 4);
        assert_eq!(
            run(&mut c, &mut m, EXIT, 1),
            Ok(RunReport {
                instructions: 1,
                x0: 42
            })
        );
        let mut fresh = initial;
        assert_eq!(
            run(&mut fresh, &mut m, EXIT, 4),
            Ok(RunReport {
                instructions: 4,
                x0: 42
            })
        );
        assert_eq!(fresh, c);
    }
    #[test]
    fn blr_x30_reads_old_link_and_does_not_halt_at_sentinel() {
        let (mut c, mut m) = start(&[0xd63f03c0]); // BLR X30
        assert_eq!(step(&mut c, &mut m, EXIT), Ok(StepOutcome::Continue));
        assert_eq!(c.pc(), EXIT);
        assert_eq!(c.read(x(30), Width::X64), CODE + 4);
    }
    #[test]
    fn blr_xzr_is_zero_not_sp_and_destination_fetch_is_deferred() {
        let (mut c, mut m) = start(&[0xd63f03e0]); // BLR XZR
        c.write(sp(), Width::X64, DATA);
        assert_eq!(step(&mut c, &mut m, EXIT), Ok(StepOutcome::Continue));
        assert_eq!(c.pc(), 0);
        assert_eq!(c.read(x(30), Width::X64), CODE + 4);
        assert_eq!(c.read(sp(), Width::X64), DATA);
        let before = c.clone();
        assert!(matches!(
            step(&mut c, &mut m, EXIT),
            Err(MachineError::Memory { pc: 0, .. })
        ));
        assert_eq!(c, before);
    }
    #[test]
    fn blr_unaligned_target_preserves_lr_and_cpu() {
        let (mut c, mut m) = start(&[0xd63f03c0]); // BLR X30
        c.write(x(30), Width::X64, CODE + 1);
        let before = c.clone();
        assert_eq!(
            step(&mut c, &mut m, EXIT),
            Err(MachineError::InvalidPc {
                pc: CODE,
                error: PcError::Unaligned(CODE + 1)
            })
        );
        assert_eq!(c, before);
    }
    #[test]
    fn only_ret_to_sentinel_finishes() {
        // RET X2; MOVZ X0,#1; RET. A real internal return branches, not halts.
        let (mut c, mut m) = start(&[0xd65f0040, 0xd2800020, RET_LR]);
        c.write(x(2), Width::X64, CODE + 8);
        assert_eq!(
            run(&mut c, &mut m, EXIT, 2),
            Ok(RunReport {
                instructions: 2,
                x0: 0
            })
        );
        // Arriving at the same address via fallthrough does not cause a return.
        c.set_pc(CODE + 4).unwrap();
        assert_eq!(step(&mut c, &mut m, CODE + 8), Ok(StepOutcome::Continue));
        c.set_pc(CODE).unwrap();
        c.write(x(2), Width::X64, CODE + 1);
        let before = c.clone();
        assert_eq!(
            step(&mut c, &mut m, EXIT),
            Err(MachineError::InvalidPc {
                pc: CODE,
                error: PcError::Unaligned(CODE + 1)
            })
        );
        assert_eq!(c, before);
    }
    #[test]
    fn rejects_invalid_controls_without_retiring() {
        let (mut c, mut m) = start(&[RET_LR]);
        let before = c.clone();
        assert_eq!(
            run(&mut c, &mut m, EXIT, 0),
            Err(MachineError::BudgetExhausted {
                retired: 0,
                pc: CODE
            })
        );
        assert_eq!(
            run(&mut c, &mut m, EXIT, MAX_STEPS + 1),
            Err(MachineError::ExcessiveBudget(MAX_STEPS + 1))
        );
        assert_eq!(
            run(&mut c, &mut m, 3, 1),
            Err(MachineError::InvalidSentinel(3))
        );
        assert_eq!(c, before);
    }
}
