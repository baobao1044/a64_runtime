//! Closed owner-controlled allocation gate: two real ARM64 PLT calls, two
//! bounded modeled guest arena services, and no provider code execution.

use crate::elf_import::{AllocationImportPlan, ImportError, plan_allocation_import_pair};
use crate::elf_import_map::{ImportMapError, map_allocation_import_pair};
use crate::guest_arena::{ArenaError, GuestArena};
use crate::guest_cpu::{CpuState, Reg, Reg31Role, Width as CpuWidth};
use crate::guest_decode::{self, Instruction, Width};
use crate::guest_machine::{self, MachineError, StepOutcome};
use crate::guest_mem::{Access, GuestMemory, MemError, Perms};
use std::fmt;

const STACK_BASE: u64 = 0x6000_0000;
const STACK_LEN: usize = 4096;
const STACK_TOP: u64 = STACK_BASE + STACK_LEN as u64;
const HEAP_BASE: u64 = 0x1_6300_0000;
const HEAP_SPAN: usize = 4096;
const HALT: u64 = 0x7000_0000;
const PAGE_LOW: u64 = 0xfff;
const ALLOCATION_LEN: usize = 16;
const EXPECTED: u32 = 42;
const ACTUAL: u64 = 22;
const SERVICES: u64 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AllocationImportOutcome {
    pub value: u32,
    /// All charged steps, including the two modeled imports.
    pub guest_steps: u64,
    pub interpreted_steps: u64,
    pub modeled_calls: u64,
}

#[derive(Debug)]
pub enum AllocationImportError {
    Plan(ImportError),
    Map(ImportMapError),
    Memory(MemError),
    Arena(ArenaError),
    Machine(MachineError),
    Unsupported(&'static str),
}
impl fmt::Display for AllocationImportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Plan(e) => e.fmt(f),
            Self::Map(e) => e.fmt(f),
            Self::Memory(e) => e.fmt(f),
            Self::Arena(e) => e.fmt(f),
            Self::Machine(e) => e.fmt(f),
            Self::Unsupported(reason) => write!(f, "unsupported owned allocation call: {reason}"),
        }
    }
}
impl std::error::Error for AllocationImportError {}

use AllocationImportError::{Arena, Machine, Memory, Unsupported as Bad};
type R<T> = Result<T, AllocationImportError>;

#[derive(Debug)]
struct Hook {
    got: u64,
    target: u64,
    link: u64,
}

struct Path {
    before_alloc: [u64; 8],
    before_free: [u64; 10],
    end: [u64; 4],
    malloc: Hook,
    free: Hook,
}

fn add(at: u64, offset: u64) -> R<u64> {
    at.checked_add(offset).ok_or(Bad("guest address overflow"))
}

fn pcs<const N: usize>(at: u64) -> R<[u64; N]> {
    let mut result = [0; N];
    for (i, dst) in result.iter_mut().enumerate() {
        *dst = add(at, i as u64 * 4)?;
    }
    Ok(result)
}

fn word(mem: &GuestMemory, pc: u64) -> R<u32> {
    mem.fetch_u32(pc).map_err(Memory)
}

fn op(mem: &GuestMemory, pc: u64) -> R<Instruction> {
    guest_decode::decode(word(mem, pc)?).map_err(|_| Bad("invalid caller or PLT opcode"))
}

fn verify_stub(mem: &GuestMemory, bl_pc: u64, stub: u64, hook: &Hook) -> R<[u64; 4]> {
    use Instruction::*;
    let Bl { offset } = op(mem, bl_pc)? else {
        return Err(Bad("caller must use its two direct BL instructions"));
    };
    if bl_pc.checked_add_signed(offset) != Some(stub) || add(bl_pc, 4)? != hook.link {
        return Err(Bad("BL does not target its own symbol stub or link"));
    }

    let addresses = pcs::<4>(stub)?;
    let [
        Adrp {
            rd: 16,
            offset: page_delta,
        },
        LoadStoreUimm {
            width: Width::X64,
            rt: 17,
            rn: 16,
            offset: lo,
            load: true,
        },
        AddSubImm {
            width: Width::X64,
            rd: 16,
            rn: 16,
            imm,
            sub: false,
            set_flags: false,
        },
        Br { rn: 17 },
    ] = [
        op(mem, addresses[0])?,
        op(mem, addresses[1])?,
        op(mem, addresses[2])?,
        op(mem, addresses[3])?,
    ]
    else {
        return Err(Bad("unexpected LLD symbol PLT"));
    };
    let slot = (stub & !PAGE_LOW)
        .checked_add_signed(page_delta)
        .and_then(|page| page.checked_add(lo));
    if slot != Some(hook.got) || lo != imm || lo > PAGE_LOW {
        return Err(Bad("stub does not address its own GOT"));
    }
    if mem.read_u64(hook.got).map_err(Memory)? != hook.target {
        return Err(Bad("staged GOT does not point to the verified marker"));
    }
    Ok(addresses)
}

fn verify_path(mem: &GuestMemory, plan: &AllocationImportPlan) -> R<Path> {
    if plan.alloc_got == plan.free_got || plan.alloc_marker == plan.free_marker {
        return Err(Bad("malloc and free bindings must be distinct"));
    }
    let entry = plan.consumer_entry;
    let t = pcs::<14>(entry)?;
    // Fixed stack/size, in-bounds 32-bit store+load, spill before free, clear
    // scratch W9, then reload W0 from the private stack and restore LR/SP.
    // This preflight deliberately admits no arbitrary address arithmetic.
    for (index, expected) in [
        (0, 0xd10043ff),  // SUB SP,SP,#16
        (1, 0xf90007fe),  // STR X30,[SP,#8]
        (2, 0xd2800200),  // MOVZ X0,#16
        (4, 0x52800549),  // MOVZ W9,#42
        (5, 0xb9000009),  // STR W9,[X0]
        (6, 0xb9400009),  // LDR W9,[X0]
        (7, 0xb90003e9),  // STR W9,[SP]
        (8, 0x52800009),  // MOVZ W9,#0
        (10, 0xb94003e0), // LDR W0,[SP]
        (11, 0xf94007fe), // LDR X30,[SP,#8]
        (12, 0x910043ff), // ADD SP,SP,#16
        (13, 0xd65f03c0), // RET X30
    ] {
        if word(mem, t[index])? != expected {
            return Err(Bad(
                "consumer allocation/store/load/frame sequence does not match",
            ));
        }
    }

    // The dual-import planner admits a 56-byte text followed by PLT0 (32)
    // and two ordered 16-byte symbol stubs. Neither PLT0 nor either provider
    // BRK can appear among the admitted interpreter fetch addresses.
    let alloc_stub = add(entry, 56 + 32)?;
    let free_stub = add(alloc_stub, 16)?;
    let malloc = Hook {
        got: plan.alloc_got,
        target: plan.alloc_marker,
        link: t[4],
    };
    let free = Hook {
        got: plan.free_got,
        target: plan.free_marker,
        link: t[10],
    };
    let a = verify_stub(mem, t[3], alloc_stub, &malloc)?;
    let b = verify_stub(mem, t[9], free_stub, &free)?;
    Ok(Path {
        before_alloc: [t[0], t[1], t[2], t[3], a[0], a[1], a[2], a[3]],
        before_free: [t[4], t[5], t[6], t[7], t[8], t[9], b[0], b[1], b[2], b[3]],
        end: [t[10], t[11], t[12], t[13]],
        malloc,
        free,
    })
}

fn x(reg: u8) -> Reg {
    Reg::new(reg, Reg31Role::Zero).expect("known guest register")
}

fn sp() -> Reg {
    Reg::new(31, Reg31Role::StackPointer).expect("known stack register")
}

fn rx(cpu: &CpuState, reg: u8) -> u64 {
    cpu.read(x(reg), CpuWidth::X64)
}

fn saved(reg: u8) -> u64 {
    0x1122_3344_5566_7700 | u64::from(reg)
}

struct Meter {
    budget: u64,
    actual: u64,
    services: u64,
}

impl Meter {
    fn used(&self) -> u64 {
        self.actual + self.services
    }

    fn require(&self, cpu: &CpuState) -> R<()> {
        if self.used() == self.budget {
            return Err(Machine(MachineError::BudgetExhausted {
                retired: self.used(),
                pc: cpu.pc(),
            }));
        }
        Ok(())
    }

    fn segment(
        &mut self,
        cpu: &mut CpuState,
        heap: &mut GuestArena,
        pcs: &[u64],
        final_ret: bool,
    ) -> R<()> {
        for (i, &pc) in pcs.iter().enumerate() {
            if cpu.pc() != pc {
                return Err(Bad("unexpected next interpreter PC"));
            }
            self.require(cpu)?;
            let step = guest_machine::step(cpu, heap.memory_mut(), HALT).map_err(Machine)?;
            if (step == StepOutcome::Returned) != (final_ret && i + 1 == pcs.len()) {
                return Err(Bad("RET occurred outside the admitted final site"));
            }
            self.actual += 1;
        }
        Ok(())
    }

    fn prepare_hook(&self, cpu: &CpuState, hook: &Hook, expected_x0: u64) -> R<CpuState> {
        if cpu.pc() != hook.target
            || rx(cpu, 16) != hook.got
            || rx(cpu, 17) != hook.target
            || rx(cpu, 30) != hook.link
            || rx(cpu, 0) != expected_x0
            || cpu.read(sp(), CpuWidth::X64) != STACK_TOP - 16
        {
            return Err(Bad(
                "wrong modeled target, slot, return link, argument, or frame",
            ));
        }
        self.require(cpu)?;
        // Prove the next PC before any effect; never step at hook.target.
        let mut after = cpu.clone();
        after
            .set_pc(hook.link)
            .map_err(|_| Bad("unaligned modeled return address"))?;
        Ok(after)
    }
}

fn prepare(
    consumer: &[u8],
    consumer_base: u64,
    provider: &[u8],
    provider_base: u64,
) -> R<(GuestArena, Path)> {
    let plan = plan_allocation_import_pair(consumer, consumer_base, provider, provider_base)
        .map_err(AllocationImportError::Plan)?;
    let mut memory = map_allocation_import_pair(consumer, consumer_base, provider, provider_base)
        .map_err(AllocationImportError::Map)?;
    let path = verify_path(&memory, &plan)?;
    memory
        .map(STACK_BASE, STACK_LEN, Perms::READ_WRITE, &[])
        .map_err(Memory)?;
    let heap = GuestArena::with_memory(memory, HEAP_BASE, HEAP_SPAN as u64).map_err(Arena)?;
    Ok((heap, path))
}

fn run_prepared(heap: &mut GuestArena, path: &Path, budget: u64) -> R<AllocationImportOutcome> {
    let mut cpu = CpuState::default();
    cpu.set_pc(path.before_alloc[0])
        .map_err(|_| Bad("unaligned consumer entry point"))?;
    cpu.write(sp(), CpuWidth::X64, STACK_TOP);
    cpu.write(x(30), CpuWidth::X64, HALT);
    for reg in 19..=29 {
        cpu.write(x(reg), CpuWidth::X64, saved(reg));
    }
    let mut meter = Meter {
        budget,
        actual: 0,
        services: 0,
    };
    let initial_regions = heap.memory().region_count();
    let initial_size = heap.memory().mapped_bytes();

    meter.segment(&mut cpu, heap, &path.before_alloc, false)?;
    let mut after = meter.prepare_hook(&cpu, &path.malloc, ALLOCATION_LEN as u64)?;
    let address = heap.malloc(rx(&cpu, 0)).map_err(Arena)?;
    if address != HEAP_BASE
        || !address.is_multiple_of(16)
        || heap.live_bytes() != ALLOCATION_LEN as u64
        || heap.allocated_count() != 1
    {
        return Err(Bad(
            "controlled malloc did not create a fresh aligned block",
        ));
    }
    let mut block = [0xff; ALLOCATION_LEN];
    heap.read(address, &mut block).map_err(Memory)?;
    if block != [0; ALLOCATION_LEN]
        || heap.memory().fetch_u32(address)
            != Err(MemError::PermissionDenied {
                address,
                access: Access::Execute,
            })
    {
        return Err(Bad("allocated block must be zero and non-executable"));
    }
    heap.memory()
        .ensure_unmapped(add(address, ALLOCATION_LEN as u64)?, 16)
        .map_err(Memory)?;
    after.write(x(0), CpuWidth::X64, address);
    cpu = after;
    meter.services += 1;

    meter.segment(&mut cpu, heap, &path.before_free, false)?;
    let after = meter.prepare_hook(&cpu, &path.free, address)?;
    // Checked only while the allocation is live: host reads verify an
    // actual guest store, and the consumer's spill proves the guest's load.
    heap.read(address, &mut block).map_err(Memory)?;
    if block[..4] != EXPECTED.to_le_bytes()
        || block[4..].iter().any(|&v| v != 0)
        || heap.memory().read_u32(STACK_TOP - 16).map_err(Memory)? != EXPECTED
        || rx(&cpu, 9) != 0
    {
        return Err(Bad(
            "guest store/load or stack spill did not produce the expected scalar",
        ));
    }
    heap.free(rx(&cpu, 0)).map_err(Arena)?;
    // Verify region metadata, not a read or fetch at released memory.
    heap.memory()
        .ensure_unmapped(HEAP_BASE, HEAP_SPAN)
        .map_err(Memory)?;
    if heap.live_bytes() != 0
        || heap.allocated_count() != 0
        || heap.memory().region_count() != initial_regions
        || heap.memory().mapped_bytes() != initial_size
    {
        return Err(Bad("free did not restore an empty guest heap"));
    }
    cpu = after; // void free does not change any general-purpose register
    meter.services += 1;

    meter.segment(&mut cpu, heap, &path.end, true)?;
    if cpu.pc() != HALT
        || cpu.read(sp(), CpuWidth::X64) != STACK_TOP
        || rx(&cpu, 30) != HALT
        || (19..=29).any(|r| rx(&cpu, r) != saved(r))
        || meter.actual != ACTUAL
        || meter.services != SERVICES
        || rx(&cpu, 0) != u64::from(EXPECTED)
    {
        return Err(Bad(
            "unexpected final result, caller state, or step accounting",
        ));
    }
    Ok(AllocationImportOutcome {
        value: rx(&cpu, 0) as u32,
        guest_steps: meter.used(),
        interpreted_steps: meter.actual,
        modeled_calls: meter.services,
    })
}

/// Run the no-argument allocation proof in fresh exclusive guest memory.
/// One charge per real caller/PLT instruction and per successful service.
/// Never publishes an allocation pointer or any partial state on failure.
pub fn run_allocation_import(
    consumer: &[u8],
    consumer_base: u64,
    provider: &[u8],
    provider_base: u64,
    budget: u64,
) -> R<AllocationImportOutcome> {
    if budget > guest_machine::MAX_STEPS {
        return Err(Machine(MachineError::ExcessiveBudget(budget)));
    }
    let (mut heap, path) = prepare(consumer, consumer_base, provider, provider_base)?;
    run_prepared(&mut heap, &path, budget)
}

#[cfg(test)]
mod tests {
    use super::*;

    const C: &[u8] = include_bytes!("../fixtures/arm_alloc/libconsumer.so");
    const P: &[u8] = include_bytes!("../fixtures/arm_alloc/libowned_alloc.so");
    const A: (u64, u64) = (0x4000_0000, 0x4010_0000);
    const B: (u64, u64) = (0x4030_0000, 0x4020_0000);

    #[test]
    fn caller_plt_round_trip_releases_the_allocation_at_both_placements() {
        for (cb, pb) in [A, B] {
            let (mut heap, path) = prepare(C, cb, P, pb).unwrap();
            let proof = run_prepared(&mut heap, &path, 24).unwrap();
            assert_eq!(
                proof,
                AllocationImportOutcome {
                    value: 42,
                    guest_steps: 24,
                    interpreted_steps: 22,
                    modeled_calls: 2,
                }
            );
            assert_eq!(heap.allocated_count(), 0);
            assert_eq!(heap.memory().ensure_unmapped(HEAP_BASE, HEAP_SPAN), Ok(()));
            assert_eq!(
                heap.memory().fetch_u32(STACK_BASE),
                Err(MemError::PermissionDenied {
                    address: STACK_BASE,
                    access: Access::Execute,
                })
            );
            assert_eq!(heap.memory().read_u32(STACK_TOP - 16), Ok(42));
        }
    }

    #[test]
    fn every_short_budget_returns_only_an_error() {
        for (cb, pb) in [A, B] {
            for budget in 0..24 {
                let error = run_allocation_import(C, cb, P, pb, budget).unwrap_err();
                assert!(
                    matches!(error, Machine(MachineError::BudgetExhausted { retired, .. })
                    if retired == budget),
                    "{budget}: {error:?}"
                );
            }
            let error = run_allocation_import(C, cb, P, pb, 23).unwrap_err();
            assert!(
                matches!(error, Machine(MachineError::BudgetExhausted { retired: 23, pc })
                if pc == cb + 0x102bc)
            );
        }
    }

    #[test]
    fn budgets_at_each_marker_do_not_charge_or_invoke_that_service() {
        let (mut heap, path) = prepare(C, A.0, P, A.1).unwrap();
        let error = run_prepared(&mut heap, &path, 8).unwrap_err();
        assert!(
            matches!(error, Machine(MachineError::BudgetExhausted { retired: 8, pc })
            if pc == path.malloc.target)
        );
        assert_eq!(heap.allocated_count(), 0);
        let (mut heap, path) = prepare(C, A.0, P, A.1).unwrap();
        let error = run_prepared(&mut heap, &path, 19).unwrap_err();
        assert!(
            matches!(error, Machine(MachineError::BudgetExhausted { retired: 19, pc })
            if pc == path.free.target)
        );
        assert_eq!(heap.allocated_count(), 1);
        assert_eq!(heap.memory().read_u32(HEAP_BASE), Ok(42));
        let (mut heap, path) = prepare(C, A.0, P, A.1).unwrap();
        let error = run_prepared(&mut heap, &path, 20).unwrap_err();
        assert!(
            matches!(error, Machine(MachineError::BudgetExhausted { retired: 20, pc })
            if pc == path.free.link)
        );
        assert_eq!(heap.allocated_count(), 0);
        assert_eq!(heap.memory().ensure_unmapped(HEAP_BASE, HEAP_SPAN), Ok(()));
    }

    #[test]
    fn wrong_bl_or_swapped_got_cannot_enter_either_hook() {
        let mut bad = C.to_vec();
        // Point the first BL at the other owned stub; this is not an
        // admitted ordering even though the target is in RX.
        bad[0x294..0x298].copy_from_slice(&0x9400_0017_u32.to_le_bytes());
        let error = run_allocation_import(&bad, A.0, P, A.1, 0).unwrap_err();
        assert!(matches!(error, Bad(_)), "{error:?}");
        let plan = plan_allocation_import_pair(C, A.0, P, A.1).unwrap();
        let mut memory = map_allocation_import_pair(C, A.0, P, A.1).unwrap();
        memory.write_u64(plan.alloc_got, plan.free_marker).unwrap();
        assert!(matches!(verify_path(&memory, &plan), Err(Bad(_))));
    }

    #[test]
    fn private_heap_or_stack_cannot_overlap_elf_layout() {
        let on_heap = run_allocation_import(C, HEAP_BASE, P, A.1, 24).unwrap_err();
        assert!(
            matches!(on_heap, Arena(ArenaError::Memory(MemError::Overlap))),
            "{on_heap:?}"
        );
        let on_stack = run_allocation_import(C, STACK_BASE, P, A.1, 24).unwrap_err();
        assert!(
            matches!(on_stack, Memory(MemError::Overlap)),
            "{on_stack:?}"
        );
    }
}
