//! Owned BL -> real symbol PLT -> bounded modeled memcpy -> RET smoke.
//! No native libc, host pointer, filesystem resolution, or provider execution.

use crate::elf_import::{FunctionImportPlan, ImportError, plan_memcpy_import_pair};
use crate::elf_import_map::{ImportMapError, map_memcpy_import_pair};
use crate::elf_symbols::{SymbolError, find_export};
use crate::guest_c_abi::{GuestCAbiError, MAX_MEMCPY_BYTES, guest_memcpy};
use crate::guest_cpu::{CpuState, Reg, Reg31Role, Width as CpuWidth};
use crate::guest_decode::{self, Instruction, Width};
use crate::guest_machine::{self, MachineError, StepOutcome};
use crate::guest_mem::{GuestMemory, MemError, Perms};
use std::fmt;

const ENTRY: &str = "call_owned_memcpy";
// The only scope exposed to the bounded service is this fresh private address
// space. Distinct full-width, deliberately unaligned guest addresses are inputs.
const SRC: u64 = 0x1_6100_003d;
const DST: u64 = 0x1_6200_004b;
const SCRATCH_LEN: usize = 2 * 4096;
const GUARD_BYTE: u8 = 0xd3;
const GUARD: [u8; 16] = [GUARD_BYTE; 16];
const FILL: u8 = 0xa7;
const STACK_BASE: u64 = 0x6000_0000;
const STACK_LEN: usize = 4096;
const SP_TOP: u64 = STACK_BASE + STACK_LEN as u64;
const STOP_PC: u64 = 0x7000_0000;
const PAGE_MASK: u64 = 0xfff;
const CALLER_BYTES: u64 = 24;
const PLT0_BYTES: u64 = 32;
const STEPS: u64 = 11;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemcpyImportOutcome {
    /// Entire owned destination payload, including uncopied fill bytes.
    pub destination: Vec<u8>,
    /// Full-width guest destination address returned in X0.
    pub return_address: u64,
    /// Ten interpreted instructions plus one modeled service.
    pub guest_steps: u64,
    pub modeled_calls: u64,
}

#[derive(Debug)]
pub enum MemcpyImportError {
    Symbol(SymbolError),
    Plan(ImportError),
    Map(ImportMapError),
    Memory(MemError),
    Machine(MachineError),
    CAbi(GuestCAbiError),
    Unsupported(&'static str),
}

impl fmt::Display for MemcpyImportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Symbol(e) => e.fmt(f),
            Self::Plan(e) => e.fmt(f),
            Self::Map(e) => e.fmt(f),
            Self::Memory(e) => e.fmt(f),
            Self::Machine(e) => e.fmt(f),
            Self::CAbi(e) => e.fmt(f),
            Self::Unsupported(reason) => write!(f, "unsupported owned memcpy call: {reason}"),
        }
    }
}
impl std::error::Error for MemcpyImportError {}

use MemcpyImportError::{CAbi, Machine, Memory, Unsupported as Bad};
type R<T> = Result<T, MemcpyImportError>;

struct Path {
    prefix: [u64; 7],
    suffix: [u64; 3],
}

fn at(base: u64, add: u64) -> R<u64> {
    base.checked_add(add).ok_or(Bad("guest address overflow"))
}

fn word(mem: &GuestMemory, pc: u64) -> R<u32> {
    mem.fetch_u32(pc).map_err(Memory)
}

fn op(mem: &GuestMemory, pc: u64) -> R<Instruction> {
    guest_decode::decode(word(mem, pc)?).map_err(|_| Bad("invalid caller or PLT opcode"))
}

fn verify_path(mem: &GuestMemory, entry: u64, linked: &FunctionImportPlan) -> R<Path> {
    // Admit exactly SUB SP,#16; STR X30,[SP,#8]; BL; LDR X30,[SP,#8];
    // ADD SP,#16; RET X30. Only BL's signed target is derived from code.
    for (offset, expected) in [
        (0, 0xd10043ff),
        (4, 0xf90007fe),
        (12, 0xf94007fe),
        (16, 0x910043ff),
        (20, 0xd65f03c0),
    ] {
        if word(mem, at(entry, offset)?)? != expected {
            return Err(Bad("unexpected frame, stack slot, or consumer return"));
        }
    }
    let bl = at(entry, 8)?;
    let Instruction::Bl { offset } = op(mem, bl)? else {
        return Err(Bad("expected a direct BL to the owned PLT symbol entry"));
    };
    // The admitted ELF profile has contiguous 24-byte .text + 32-byte PLT0
    // + 16-byte symbol PLT. The resolver PLT0 is deliberately never entered.
    let plt = at(entry, CALLER_BYTES + PLT0_BYTES)?;
    if bl.checked_add_signed(offset) != Some(plt) {
        return Err(Bad("BL does not target the sole symbol PLT entry"));
    }
    let p1 = at(plt, 4)?;
    let p2 = at(plt, 8)?;
    let br = at(plt, 12)?;
    use Instruction::*;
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
    ] = [op(mem, plt)?, op(mem, p1)?, op(mem, p2)?, op(mem, br)?]
    else {
        return Err(Bad("expected the exact ADRP/LDR/ADD/BR PLT shape"));
    };
    let slot = (plt & !PAGE_MASK)
        .checked_add_signed(page_delta)
        .and_then(|p| p.checked_add(lo));
    if lo > PAGE_MASK || lo != imm || slot != Some(linked.got_addr) {
        return Err(Bad("PLT address disagrees with the admitted GOT slot"));
    }
    if mem.read_u64(linked.got_addr).map_err(Memory)? != linked.function_addr {
        return Err(Bad(
            "GOT pointer disagrees with the admitted provider entry",
        ));
    }
    Ok(Path {
        prefix: [entry, at(entry, 4)?, bl, plt, p1, p2, br],
        suffix: [at(entry, 12)?, at(entry, 16)?, at(entry, 20)?],
    })
}

fn check_fuel(cpu: &CpuState, used: u64, budget: u64) -> R<()> {
    if used == budget {
        return Err(Machine(MachineError::BudgetExhausted {
            retired: used,
            pc: cpu.pc(),
        }));
    }
    Ok(())
}

fn step(
    cpu: &mut CpuState,
    mem: &mut GuestMemory,
    pc: u64,
    should_return: bool,
    used: &mut u64,
    budget: u64,
) -> R<()> {
    if cpu.pc() != pc {
        return Err(Bad("interpreter PC left the admitted consumer path"));
    }
    check_fuel(cpu, *used, budget)?;
    let result = guest_machine::step(cpu, mem, STOP_PC).map_err(Machine)?;
    if (result == StepOutcome::Returned) != should_return {
        return Err(Bad("unexpected return in caller or PLT"));
    }
    *used += 1;
    Ok(())
}

fn x(r: u8) -> Reg {
    Reg::new(r, Reg31Role::Zero).expect("constant argument, scratch or link register")
}

fn sp() -> Reg {
    Reg::new(31, Reg31Role::StackPointer).expect("constant stack register")
}

fn saved(r: u8) -> u64 {
    0x1122_3344_5566_7700 | u64::from(r)
}

fn preflight(
    consumer: &[u8],
    consumer_base: u64,
    provider: &[u8],
    provider_base: u64,
) -> R<(GuestMemory, FunctionImportPlan, Path)> {
    let export = find_export(consumer, ENTRY).map_err(MemcpyImportError::Symbol)?;
    if export.size != CALLER_BYTES {
        return Err(Bad("unexpected caller size"));
    }
    let entry = at(consumer_base, export.value)?;
    let linked = plan_memcpy_import_pair(consumer, consumer_base, provider, provider_base)
        .map_err(MemcpyImportError::Plan)?;
    let memory = map_memcpy_import_pair(consumer, consumer_base, provider, provider_base)
        .map_err(MemcpyImportError::Map)?;
    let path = verify_path(&memory, entry, &linked)?;
    Ok((memory, linked, path))
}

fn map_scratch(mem: &mut GuestMemory, input: &[u8], dest_perms: Perms) -> R<usize> {
    let len = input.len().max(1);
    debug_assert!(len <= MAX_MEMCPY_BYTES);
    let initial_dest = [FILL; MAX_MEMCPY_BYTES];
    mem.map(STACK_BASE, STACK_LEN, Perms::READ_WRITE, &[])
        .map_err(Memory)?;
    mem.map(SRC, len, Perms::READ, input).map_err(Memory)?;
    mem.map(DST, len, dest_perms, &initial_dest[..len])
        .map_err(Memory)?;
    // Reserve whole scratch pages, including protected padding, so an ELF
    // segment cannot share a page with the writable destination even when
    // the ranges would otherwise be disjoint at byte granularity.
    let padding = [GUARD_BYTE; SCRATCH_LEN];
    for addr in [SRC, DST] {
        let page = addr & !PAGE_MASK;
        let prefix = (addr - page) as usize;
        let suffix = SCRATCH_LEN - prefix - len;
        mem.map(page, prefix, Perms::READ, &padding[..prefix])
            .map_err(Memory)?;
        mem.map(
            at(addr, len as u64)?,
            suffix,
            Perms::READ,
            &padding[..suffix],
        )
        .map_err(Memory)?;
    }
    Ok(len)
}

fn run_checked(
    mem: &mut GuestMemory,
    linked: &FunctionImportPlan,
    path: &Path,
    count: u64,
    budget: u64,
) -> R<(u64, u64)> {
    let mut cpu = CpuState::default();
    cpu.set_pc(path.prefix[0])
        .map_err(|_| Bad("unaligned consumer entry"))?;
    for (r, v) in [(0, DST), (1, SRC), (2, count), (30, STOP_PC)] {
        cpu.write(x(r), CpuWidth::X64, v);
    }
    cpu.write(sp(), CpuWidth::X64, SP_TOP);
    for r in 19..=29 {
        cpu.write(x(r), CpuWidth::X64, saved(r));
    }

    let mut used = 0;
    for pc in path.prefix {
        step(&mut cpu, mem, pc, false, &mut used, budget)?;
    }
    // BR has just actually retired. Do not fetch the provider's instructions:
    // intercept only the computed target, link register and validated ABI.
    let read = |r| cpu.read(x(r), CpuWidth::X64);
    if cpu.pc() != linked.function_addr
        || read(16) != linked.got_addr
        || read(17) != linked.function_addr
        || read(30) != path.suffix[0]
        || cpu.read(sp(), CpuWidth::X64) != SP_TOP - 16
        || (read(0), read(1), read(2)) != (DST, SRC, count)
    {
        return Err(Bad("wrong PLT target, caller link, or C ABI arguments"));
    }
    check_fuel(&cpu, used, budget)?;
    // Stage the architectural return before any copy. Only PC and X0 change
    // in the modeled service. Error from guest_memcpy is all-or-nothing.
    let mut next = cpu.clone();
    next.set_pc(path.suffix[0])
        .map_err(|_| Bad("unaligned modeled return"))?;
    let returned = guest_memcpy(mem, read(0), read(1), read(2)).map_err(CAbi)?;
    next.write(x(0), CpuWidth::X64, returned);
    cpu = next;
    used += 1;

    for (index, pc) in path.suffix.into_iter().enumerate() {
        step(
            &mut cpu,
            mem,
            pc,
            index + 1 == path.suffix.len(),
            &mut used,
            budget,
        )?;
    }
    if used != STEPS
        || cpu.pc() != STOP_PC
        || cpu.read(x(0), CpuWidth::X64) != DST
        || cpu.read(x(1), CpuWidth::X64) != SRC
        || cpu.read(x(2), CpuWidth::X64) != count
        || cpu.read(x(30), CpuWidth::X64) != STOP_PC
        || cpu.read(sp(), CpuWidth::X64) != SP_TOP
        || (19..=29).any(|r| cpu.read(x(r), CpuWidth::X64) != saved(r))
    {
        return Err(Bad(
            "wrong return value, budget use, or caller's restored state",
        ));
    }
    Ok((returned, used))
}

fn check_guards(mem: &GuestMemory, len: usize) -> R<()> {
    for addr in [SRC, DST] {
        for guard in [addr - GUARD.len() as u64, at(addr, len as u64)?] {
            let mut actual = [0; GUARD.len()];
            mem.read(guard, &mut actual).map_err(Memory)?;
            if actual != GUARD {
                return Err(Bad("payload copy changed a guard"));
            }
        }
    }
    Ok(())
}

/// Bind the owned fixture and copy up to 4096 bytes from a freshly mapped
/// source into a separate guarded guest destination. A fresh address space
/// is private to this call: neither incomplete copy progress nor partial
/// interpreter state is published if the budget or any check fails.
pub fn run_memcpy_import(
    consumer: &[u8],
    consumer_base: u64,
    provider: &[u8],
    provider_base: u64,
    src: &[u8],
    count: u64,
    budget: u64,
) -> R<MemcpyImportOutcome> {
    if src.len() > MAX_MEMCPY_BYTES || count > src.len() as u64 {
        return Err(Bad("copy length exceeds the bounded owned source"));
    }
    if budget > guest_machine::MAX_STEPS {
        return Err(Machine(MachineError::ExcessiveBudget(budget)));
    }
    let (mut mem, linked, path) = preflight(consumer, consumer_base, provider, provider_base)?;
    let len = map_scratch(&mut mem, src, Perms::READ_WRITE)?;
    let (return_address, guest_steps) = run_checked(&mut mem, &linked, &path, count, budget)?;
    check_guards(&mem, len)?;
    let mut source_copy = [0; MAX_MEMCPY_BYTES];
    let mut destination = vec![0; src.len()];
    mem.read(SRC, &mut source_copy[..src.len()])
        .map_err(Memory)?;
    mem.read(DST, &mut destination).map_err(Memory)?;
    if &source_copy[..src.len()] != src || destination[count as usize..].iter().any(|&b| b != FILL)
    {
        return Err(Bad("copy changed the source or uncopied destination"));
    }
    Ok(MemcpyImportOutcome {
        destination,
        return_address,
        guest_steps,
        modeled_calls: 1,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guest_mem::Access;

    const C: &[u8] = include_bytes!("../fixtures/arm_memcpy/libconsumer.so");
    const P: &[u8] = include_bytes!("../fixtures/arm_memcpy/libowned_memcpy_support.so");
    const A: (u64, u64) = (0x4000_0000, 0x4010_0000);
    const B: (u64, u64) = (0x4030_0000, 0x4020_0000);

    #[test]
    fn real_plt_calls_copy_two_different_inputs_at_both_bias_orders() {
        for (cb, pb) in [A, B] {
            for (input, expect) in [
                ([0xfe, 0, 0x80, 0x12], [0xfe, 0, 0x80, FILL]),
                ([9, 0xa2, 0, 0xff], [9, 0xa2, 0, FILL]),
            ] {
                let proof = run_memcpy_import(C, cb, P, pb, &input, 3, 11).unwrap();
                assert_eq!(
                    proof,
                    MemcpyImportOutcome {
                        destination: expect.to_vec(),
                        return_address: DST,
                        guest_steps: 11,
                        modeled_calls: 1,
                    }
                );
            }
        }
    }

    #[test]
    fn zero_and_maximum_length_are_supported_without_touching_guards() {
        let empty = run_memcpy_import(C, A.0, P, A.1, &[], 0, 11).unwrap();
        assert!(empty.destination.is_empty());
        let unchanged = run_memcpy_import(C, A.0, P, A.1, &[0x42; 4], 0, 11).unwrap();
        assert_eq!(unchanged.destination, [FILL; 4]);
        let source: Vec<u8> = (0..MAX_MEMCPY_BYTES)
            .map(|i| ((i * 71) ^ (i >> 5)) as u8)
            .collect();
        let full = run_memcpy_import(C, B.0, P, B.1, &source, MAX_MEMCPY_BYTES as u64, 11).unwrap();
        assert_eq!(full.destination, source);
        assert!(matches!(
            run_memcpy_import(C, B.0, P, B.1, &[], 1, 11),
            Err(Bad(_))
        ));
        assert!(matches!(
            run_memcpy_import(C, B.0, P, B.1, &[0; MAX_MEMCPY_BYTES + 1], 0, 11),
            Err(Bad(_))
        ));
    }

    #[test]
    fn short_fuel_stops_before_effect_and_cannot_publish_partial_proof() {
        let (mut mem, linked, path) = preflight(C, A.0, P, A.1).unwrap();
        map_scratch(&mut mem, b"ABCD", Perms::READ_WRITE).unwrap();
        let err = run_checked(&mut mem, &linked, &path, 4, 7).unwrap_err();
        assert!(
            matches!(err, Machine(MachineError::BudgetExhausted { retired: 7, pc })
            if pc == linked.function_addr)
        );
        assert_eq!(mem.read_u32(DST), Ok(u32::from_le_bytes([FILL; 4])));
        let error = run_memcpy_import(C, A.0, P, A.1, b"ABCD", 4, 10).unwrap_err();
        assert!(
            matches!(error, Machine(MachineError::BudgetExhausted { retired: 10, pc })
            if pc == A.0 + 0x1026c)
        );
    }

    #[test]
    fn entire_scratch_pages_are_reserved_away_from_guest_image_code() {
        let consumer_base = (DST & !PAGE_MASK) - 0x1_0000;
        // The consumer RX bytes would fall after the four output bytes on
        // the same page. The padding must stop that split R/W/X layout.
        let err = run_memcpy_import(C, consumer_base, P, A.1, b"ABCD", 4, 11).unwrap_err();
        assert!(matches!(err, Memory(MemError::Overlap)), "{err:?}");
    }

    #[test]
    fn read_only_destination_refuses_the_modeled_operation_without_a_write() {
        let (mut mem, linked, path) = preflight(C, A.0, P, A.1).unwrap();
        let len = map_scratch(&mut mem, b"ABCD", Perms::READ).unwrap();
        let err = run_checked(&mut mem, &linked, &path, 4, 11).unwrap_err();
        assert!(matches!(
            err,
            CAbi(GuestCAbiError::Memory(MemError::PermissionDenied {
                address: DST,
                access: Access::Write,
            }))
        ));
        assert_eq!(mem.read_u32(DST), Ok(u32::from_le_bytes([FILL; 4])));
        assert_eq!(mem.read_u32(SRC), Ok(u32::from_le_bytes(*b"ABCD")));
        check_guards(&mem, len).unwrap();
    }
}
