//! Hybrid A64 execution: native register-only prefixes, precise interpreter boundaries.
//! Optional per-runtime caching reuses compiled code, never fetch/decode results.
//! No speculative guest writes or guest-supplied executable bytes.

use crate::guest_cache::BlockCache;
use crate::guest_cpu::{CpuState, Reg, Reg31Role, Width};
use crate::guest_machine::{self, MachineError, StepOutcome};
use crate::guest_mem::GuestMemory;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HybridReport {
    /// Includes the final RET, whether native lowering was available or not.
    pub instructions: u64,
    pub x0: u64,
    pub native_blocks: u64,
    pub native_instructions: u64,
}

#[cfg(all(target_os = "windows", target_arch = "x86_64"))]
fn try_native(
    cpu: &mut CpuState,
    mem: &GuestMemory,
    remaining: u64,
    cache: Option<&mut BlockCache>,
) -> usize {
    use crate::guest_decode::{Instruction, decode};
    const BLOCK_LIMIT: u64 = 32;
    let mut prefix = Vec::new();
    let mut pc = cpu.pc();
    for _ in 0..remaining.min(BLOCK_LIMIT) {
        // Read ahead only. If a later PC faults, the preceding operations still retire.
        // A fetch/decode/next-PC error at the first PC is diagnosed by step().
        let Some(next_pc) = pc.checked_add(4) else {
            break;
        };
        let Ok(word) = mem.fetch_u32(pc) else { break };
        let Ok(op) = decode(word) else { break };
        match op {
            Instruction::MovZ { rd: 0..=30, .. }
            | Instruction::AddSubImm {
                rd: 0..=30,
                rn: 0..=30,
                set_flags: false,
                ..
            } => {}
            _ => break,
        }
        prefix.push(op);
        pc = next_pc;
    }
    if prefix.is_empty() {
        return 0;
    }
    // The block runner commits registers and PC only on success; an unavailable
    // backend (e.g. host disallows JIT) is not a guest execution fault.
    match cache {
        Some(cache) => cache.run_keyed(cpu.pc(), mem.code_generation(), &prefix, cpu, remaining),
        None => crate::guest_block::run(&prefix, cpu, remaining),
    }
    .unwrap_or(0)
}

/// Dispatch with single-use native blocks and no retention between calls.
pub fn run_hybrid(
    cpu: &mut CpuState,
    mem: &mut GuestMemory,
    return_sentinel: u64,
    budget: u64,
) -> Result<HybridReport, MachineError> {
    dispatch(cpu, mem, return_sentinel, budget, None)
}

/// Dispatch as in `run_hybrid`, retaining compiled, register-only prefixes.
/// Fetch and decode still occur at the current PC under the current image's
/// permissions on every visit; sharing a cache does not share guest CPU state.
pub fn run_hybrid_cached(
    cpu: &mut CpuState,
    mem: &mut GuestMemory,
    sentinel: u64,
    budget: u64,
    cache: &mut BlockCache,
) -> Result<HybridReport, MachineError> {
    dispatch(cpu, mem, sentinel, budget, Some(cache))
}

fn dispatch(
    cpu: &mut CpuState,
    mem: &mut GuestMemory,
    return_sentinel: u64,
    budget: u64,
    cache: Option<&mut BlockCache>,
) -> Result<HybridReport, MachineError> {
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    let mut cache = cache;
    #[cfg(not(all(target_os = "windows", target_arch = "x86_64")))]
    let _ = cache;
    if return_sentinel & 3 != 0 {
        return Err(MachineError::InvalidSentinel(return_sentinel));
    }
    if budget > guest_machine::MAX_STEPS {
        return Err(MachineError::ExcessiveBudget(budget));
    }
    let mut report = HybridReport::default();
    while report.instructions < budget {
        #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
        {
            let n = try_native(cpu, mem, budget - report.instructions, cache.as_deref_mut()) as u64;
            if n != 0 {
                report.instructions += n;
                report.native_blocks += 1;
                report.native_instructions += n;
                continue;
            }
        }
        let outcome = guest_machine::step(cpu, mem, return_sentinel)?;
        report.instructions += 1;
        if outcome == StepOutcome::Returned {
            report.x0 = cpu.read(
                Reg::new(0, Reg31Role::Zero).map_err(MachineError::InvalidRegister)?,
                Width::X64,
            );
            return Ok(report);
        }
    }
    Err(MachineError::BudgetExhausted {
        retired: report.instructions,
        pc: cpu.pc(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guest_mem::Perms;

    const CODE: u64 = 0x1000;
    const EXIT: u64 = 0x8000;
    const RET: u32 = 0xd65f03c0;
    const MOV1: u32 = 0xd2800021; // MOVZ X1,#1
    const ADD: u32 = 0x9100a420; // ADD X0,X1,#41

    fn setup(words: &[u32]) -> (CpuState, GuestMemory) {
        let mut cpu = CpuState::default();
        cpu.set_pc(CODE).unwrap();
        cpu.write(Reg::new(30, Reg31Role::Zero).unwrap(), Width::X64, EXIT);
        let mut mem = GuestMemory::new();
        let code: Vec<_> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        mem.map(CODE, code.len(), Perms::EXECUTE, &code).unwrap();
        (cpu, mem)
    }

    fn compare(words: &[u32], budget: u64, sentinel: u64) -> Result<HybridReport, MachineError> {
        let (mut a, mut ma) = setup(words);
        let (mut b, mut mb) = setup(words);
        let reference = guest_machine::run(&mut a, &mut ma, sentinel, budget);
        let hybrid = run_hybrid(&mut b, &mut mb, sentinel, budget);
        assert_eq!(
            reference.map(|r| (r.instructions, r.x0)),
            hybrid.map(|r| (r.instructions, r.x0))
        );
        assert_eq!(a, b);
        hybrid
    }

    #[test]
    fn native_and_fallback_share_fuel_and_complete_cpu_state() {
        // ADD SP,SP,#16 and SUBS X2,X0,#1 require the interpreter.
        let words = [MOV1, ADD, 0x910043ff, 0xf1000402, ADD, RET];
        for n in 0..words.len() as u64 {
            assert!(matches!(
                compare(&words, n, EXIT),
                Err(MachineError::BudgetExhausted { .. })
            ));
        }
        let r = compare(&words, 6, EXIT).unwrap();
        assert_eq!((r.instructions, r.x0), (6, 42));
        #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
        assert_eq!((r.native_blocks, r.native_instructions), (2, 3));
        #[cfg(not(all(target_os = "windows", target_arch = "x86_64")))]
        assert_eq!((r.native_blocks, r.native_instructions), (0, 0));
    }

    #[test]
    fn no_speculative_decode_or_fetch_fault_at_budget_boundary() {
        for words in [vec![MOV1, ADD], vec![MOV1, ADD, 0xffff_ffff]] {
            assert!(matches!(
                compare(&words, 2, EXIT),
                Err(MachineError::BudgetExhausted {
                    retired: 2,
                    pc: 0x1008
                })
            ));
            let err = compare(&words, 3, EXIT).unwrap_err();
            if words.len() == 3 {
                assert!(matches!(err, MachineError::Decode { pc: 0x1008, .. }));
            } else {
                assert!(matches!(err, MachineError::Memory { pc: 0x1008, .. }));
            }
        }
    }

    #[test]
    fn shared_bounds_and_return_contract() {
        assert!(matches!(
            compare(&[RET], 0, 1),
            Err(MachineError::InvalidSentinel(1))
        ));
        assert!(matches!(
            compare(&[RET], guest_machine::MAX_STEPS + 1, EXIT),
            Err(MachineError::ExcessiveBudget(_))
        ));
        // A RET whose target equals the first instruction is a success only when it equals the sentinel.
        assert!(matches!(
            compare(&[RET], 2, CODE),
            Err(MachineError::Memory { pc: EXIT, .. })
        ));
    }

    #[test]
    fn longer_than_one_block_keeps_exact_budget() {
        let mut words = vec![MOV1; 67];
        words.extend([ADD, RET]);
        assert!(matches!(
            compare(&words, 68, EXIT),
            Err(MachineError::BudgetExhausted { retired: 68, .. })
        ));
        let r = compare(&words, 69, EXIT).unwrap();
        assert_eq!((r.instructions, r.x0), (69, 42));
        #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
        assert_eq!((r.native_blocks, r.native_instructions), (3, 68));
    }

    #[test]
    fn runtime_cache_hits_within_a_loop_without_changing_retirement() {
        // MOV X1,#3; MOV X0,#0; loop: ADD X0,X0,#2; SUBS X1,X1,#1; CBNZ X1,loop; RET.
        // SUBS and CBNZ break the native block. The ADD repeats at the same guest PC.
        let words = [
            0xd2800061, 0xd2800000, 0x91000800, 0xf1000421, 0xb5ffffc1, RET,
        ];
        for budget in 0..=12 {
            let mut cache = BlockCache::new(4);
            let (mut a, mut ma) = setup(&words);
            let (mut b, mut mb) = setup(&words);
            let expected = run_hybrid(&mut a, &mut ma, EXIT, budget);
            let actual = run_hybrid_cached(&mut b, &mut mb, EXIT, budget, &mut cache);
            assert_eq!(expected, actual, "budget={budget}");
            assert_eq!(a, b, "budget={budget}");
            if budget == 12 {
                let r = actual.unwrap();
                assert_eq!((r.instructions, r.x0), (12, 6));
                #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
                assert_eq!((cache.stats().misses, cache.stats().hits), (2, 1));
            }
        }
    }

    #[test]
    fn same_pc_in_two_images_uses_the_current_instruction_bytes() {
        let mov_x0 = |n: u32| 0xd2800000 | (n << 5);
        let mut cache = BlockCache::new(4);
        for n in [7, 19, 7] {
            let words = [mov_x0(n), RET];
            let (mut a, mut ma) = setup(&words);
            let (mut b, mut mb) = setup(&words);
            let expected = run_hybrid(&mut a, &mut ma, EXIT, 2).unwrap();
            let actual = run_hybrid_cached(&mut b, &mut mb, EXIT, 2, &mut cache).unwrap();
            assert_eq!(actual, expected);
            assert_eq!(a, b);
            assert_eq!(actual.x0, u64::from(n));
        }
        #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
        assert_eq!((cache.stats().misses, cache.stats().hits), (2, 1));

        // A cached word at CODE cannot make a read-only page executable.
        let (mut cpu, _) = setup(&[mov_x0(7), RET]);
        let original = cpu.clone();
        let mut mem = GuestMemory::new();
        mem.map(CODE, 4, Perms::READ, &mov_x0(7).to_le_bytes())
            .unwrap();
        let stats = cache.stats();
        assert!(matches!(
            run_hybrid_cached(&mut cpu, &mut mem, EXIT, 2, &mut cache),
            Err(MachineError::Memory { pc: CODE, .. })
        ));
        assert_eq!(cpu, original);
        assert_eq!(cache.stats(), stats);
    }
}
