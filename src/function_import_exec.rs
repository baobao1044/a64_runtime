//! Interpreter smoke for one owned AArch64 cross-library function call.
//!
//! Only the bounded consumer -> LLD symbol PLT -> provider -> consumer
//! trajectory is admitted. This does not implement lazy binding, guest syscalls,
//! generic ELF execution, or a host loader.

use crate::elf_import::{
    FunctionImportPlan, ImportError, plan_function_import_pair, plan_jni_function_import_pair,
};
use crate::elf_import_map::{
    ImportMapError, map_function_import_pair, map_jni_function_import_pair,
};
use crate::elf_symbols::{SymbolError, find_export};
use crate::guest_cpu::{CpuState, Reg, Reg31Role, Width as CpuWidth};
use crate::guest_decode::{self, Instruction, Width};
use crate::guest_machine::{self, MachineError, StepOutcome};
use crate::guest_mem::{GuestMemory, MemError, Perms};
use std::fmt;

const SYMBOL: &str = "call_imported_u32";
/// Exact standard JNI export of the owned static native (I)I fixture.
pub const JNI_FUNCTION_IMPORT_SYMBOL: &str = "Java_com_example_nativefixture_Smoke_nativeAnswer";
const CALLER_WORDS: usize = 6;
const RESOLVER_PLT_BYTES: u64 = 32;
const STEPS: usize = 12;
const STACK_BYTES: usize = 4096;
const STACK_BASE: u64 = 0x6000_0000;
const STACK_TOP: u64 = STACK_BASE + STACK_BYTES as u64;
const RETURN_PC: u64 = 0x7000_0000;
const FRAME: u64 = 16;
const LR_SLOT: u64 = 8;
const PAGE_MASK: u64 = 0xfff;
const ARGUMENT_ADD_WORD: u32 = 0x1100_1c40; // ADD W0, W2, #7, verified with LLVM.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FunctionImportExecOutcome {
    pub value: u32,
    pub guest_steps: u64,
}

#[derive(Debug)]
pub enum FunctionImportExecError {
    Symbol(SymbolError),
    Plan(ImportError),
    Map(ImportMapError),
    Memory(MemError),
    Machine(MachineError),
    Unsupported(&'static str),
}

impl fmt::Display for FunctionImportExecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Symbol(e) => e.fmt(f),
            Self::Plan(e) => e.fmt(f),
            Self::Map(e) => e.fmt(f),
            Self::Memory(e) => e.fmt(f),
            Self::Machine(e) => e.fmt(f),
            Self::Unsupported(reason) => write!(f, "unsupported AArch64 function import: {reason}"),
        }
    }
}
impl std::error::Error for FunctionImportExecError {}

use FunctionImportExecError::{Machine, Memory, Unsupported as Bad};
type R<T> = Result<T, FunctionImportExecError>;

fn code_pcs<const N: usize>(base: u64) -> R<[u64; N]> {
    let mut pcs = [0; N];
    for (i, pc) in pcs.iter_mut().enumerate() {
        *pc = base
            .checked_add(i as u64 * 4)
            .ok_or(Bad("code range overflow"))?;
    }
    Ok(pcs)
}

fn op(memory: &GuestMemory, pc: u64) -> R<Instruction> {
    let word = memory.fetch_u32(pc).map_err(Memory)?;
    guest_decode::decode(word).map_err(|_| Bad("unsupported instruction in the closed call path"))
}

fn stack_adjust(sub: bool) -> Instruction {
    Instruction::AddSubImm {
        width: Width::X64,
        rd: 31,
        rn: 31,
        imm: FRAME,
        set_flags: false,
        sub,
    }
}

fn stack_lr(load: bool) -> Instruction {
    Instruction::LoadStoreUimm {
        width: Width::X64,
        rt: 30,
        rn: 31,
        offset: LR_SLOT,
        load,
    }
}

#[derive(Clone, Copy, Debug)]
enum ProviderKernel {
    Literal,
    ArgumentPlusSeven,
}

fn verified_path(
    memory: &GuestMemory,
    entry: u64,
    got: u64,
    provider: u64,
    kernel: ProviderKernel,
) -> R<[u64; STEPS]> {
    use Instruction::*;
    let caller = code_pcs::<CALLER_WORDS>(entry)?;
    let Ret { rn: 30 } = op(memory, caller[5])? else {
        return Err(Bad("consumer must return through X30"));
    };
    let Bl { offset } = op(memory, caller[2])? else {
        return Err(Bad("consumer must call the symbol PLT using BL"));
    };
    if op(memory, caller[0])? != stack_adjust(true)
        || op(memory, caller[1])? != stack_lr(false)
        || op(memory, caller[3])? != stack_lr(true)
        || op(memory, caller[4])? != stack_adjust(false)
    {
        return Err(Bad("unexpected consumer frame or saved X30 slot"));
    }
    // The bounded planner proves `.text` ends at entry+24, immediately followed
    // by a 32-byte PLT0 and one 16-byte symbol stub. Never enter PLT0 or any
    // other executable range even if the image contains a valid branch there.
    let plt = entry
        .checked_add(CALLER_WORDS as u64 * 4 + RESOLVER_PLT_BYTES)
        .ok_or(Bad("symbol PLT address overflow"))?;
    if caller[2].checked_add_signed(offset) != Some(plt) {
        return Err(Bad("BL does not target the sole local symbol PLT stub"));
    }
    let stub = code_pcs::<4>(plt)?;
    let [
        Adrp {
            rd: 16,
            offset: page_delta,
        },
        LoadStoreUimm {
            width: Width::X64,
            rt: 17,
            rn: 16,
            offset: byte_offset,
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
        op(memory, stub[0])?,
        op(memory, stub[1])?,
        op(memory, stub[2])?,
        op(memory, stub[3])?,
    ]
    else {
        return Err(Bad("unexpected ADRP/LDR/ADD/BR symbol PLT"));
    };
    let addressed_slot = (plt & !PAGE_MASK)
        .checked_add_signed(page_delta)
        .and_then(|page| page.checked_add(byte_offset));
    if byte_offset > PAGE_MASK || byte_offset != imm || addressed_slot != Some(got) {
        return Err(Bad("symbol PLT does not address the planned GOT slot"));
    }
    if memory.read_u64(got).map_err(Memory)? != provider {
        return Err(Bad(
            "mapped GOT does not point to the planned provider function",
        ));
    }
    let leaf = code_pcs::<2>(provider)?;
    if op(memory, leaf[1])? != (Ret { rn: 30 }) {
        return Err(Bad("provider must return through X30"));
    }
    match kernel {
        ProviderKernel::Literal => {
            if !matches!(
                op(memory, leaf[0])?,
                MovZ {
                    width: Width::W32,
                    rd: 0,
                    ..
                }
            ) {
                return Err(Bad("literal provider must be a MOVZ W0 and RET X30 leaf"));
            }
        }
        ProviderKernel::ArgumentPlusSeven => {
            if memory.fetch_u32(leaf[0]).map_err(Memory)? != ARGUMENT_ADD_WORD
                || op(memory, leaf[0])?
                    != (AddSubImm {
                        width: Width::W32,
                        rd: 0,
                        rn: 2,
                        imm: 7,
                        sub: false,
                        set_flags: false,
                    })
            {
                return Err(Bad(
                    "argument provider must be exact ADD W0,W2,#7 and RET X30",
                ));
            }
        }
    }
    Ok([
        caller[0], caller[1], caller[2], stub[0], stub[1], stub[2], stub[3], leaf[0], leaf[1],
        caller[3], caller[4], caller[5],
    ])
}

fn x(reg: u8) -> Reg {
    Reg::new(reg, Reg31Role::Zero).expect("constant integer register")
}

fn sp() -> Reg {
    Reg::new(31, Reg31Role::StackPointer).expect("constant stack register")
}

fn saved_value(reg: u8) -> u64 {
    0x1122_3344_5566_7700 | u64::from(reg)
}

#[derive(Debug, Clone, Copy)]
enum Call {
    Plain,
    StaticJni(i32, ProviderKernel),
}

impl Call {
    fn kernel(self) -> ProviderKernel {
        match self {
            Self::Plain => ProviderKernel::Literal,
            Self::StaticJni(_, kernel) => kernel,
        }
    }

    fn inputs(self) -> (u64, u64) {
        match self {
            // An unrelated value proves the plain provider does not receive a GOT pointer.
            Self::Plain => (0x1_2345, 0),
            // JNI static (JNIEnv *, jclass, jint): only the jint has a value in
            // this closed ABI probe. Convert through u32 to place the i32 bits
            // in W2 and clear the high half of X2, including for negatives.
            Self::StaticJni(n, _) => (0, u64::from(n as u32)),
        }
    }

    fn init(self, cpu: &mut CpuState) {
        let (x0, w2) = self.inputs();
        cpu.write(x(0), CpuWidth::X64, x0);
        cpu.write(x(1), CpuWidth::X64, 0);
        cpu.write(x(2), CpuWidth::W32, w2);
    }

    fn inputs_unchanged(self, cpu: &CpuState, before_result: bool) -> bool {
        let (x0, w2) = self.inputs();
        (!before_result || cpu.read(x(0), CpuWidth::X64) == x0)
            && cpu.read(x(1), CpuWidth::X64) == 0
            && cpu.read(x(2), CpuWidth::X64) == w2
    }
}

fn check_budget(budget: u64) -> R<()> {
    if budget > guest_machine::MAX_STEPS {
        return Err(Machine(MachineError::ExcessiveBudget(budget)));
    }
    Ok(())
}

fn entry_addr(consumer: &[u8], consumer_base: u64, symbol: &str) -> R<u64> {
    let export = find_export(consumer, symbol).map_err(FunctionImportExecError::Symbol)?;
    if export.size != CALLER_WORDS as u64 * 4 {
        return Err(Bad("expected a 24-byte consumer entry"));
    }
    consumer_base
        .checked_add(export.value)
        .ok_or(Bad("consumer entry overflow"))
}

/// Eagerly bind and run the owned, zero-argument call on fresh guest memory.
/// Admission and each retired PC are checked against one fixed-length path.
/// `budget` counts all 12 instructions, including the final consumer RET.
pub fn run_function_import(
    consumer: &[u8],
    consumer_base: u64,
    provider: &[u8],
    provider_base: u64,
    budget: u64,
) -> R<FunctionImportExecOutcome> {
    check_budget(budget)?;
    let entry = entry_addr(consumer, consumer_base, SYMBOL)?;
    let plan = plan_function_import_pair(consumer, consumer_base, provider, provider_base)
        .map_err(FunctionImportExecError::Plan)?;
    let memory = map_function_import_pair(consumer, consumer_base, provider, provider_base)
        .map_err(FunctionImportExecError::Map)?;
    run_verified(memory, entry, plan, Call::Plain, budget)
}

/// Run the exact JNI export of the owned static `(I)I` probe. X0 and X1
/// begin as zero placeholders, not real JNI handles; W2 receives `argument`.
/// No admitted instruction uses those pointers. The provider's MOVZ result
/// is independent of W2 in this probe. The returned `value` is raw W0 bits.
pub fn run_jni_function_import(
    consumer: &[u8],
    consumer_base: u64,
    provider: &[u8],
    provider_base: u64,
    argument: i32,
    budget: u64,
) -> R<FunctionImportExecOutcome> {
    run_jni_profile(
        consumer,
        consumer_base,
        provider,
        provider_base,
        Call::StaticJni(argument, ProviderKernel::Literal),
        budget,
    )
}

/// Execute the exact argument-dependent static JNI fixture. The actual
/// `jint` bits enter W2, and the admitted provider's ADD writes W0 using
/// AArch64 32-bit wraparound. X0/X1 are zero placeholders, never dereferenced.
/// Result `value` is the raw 32-bit pattern of the guest's returned W0.
pub fn run_jni_argument_import(
    consumer: &[u8],
    consumer_base: u64,
    provider: &[u8],
    provider_base: u64,
    argument: i32,
    budget: u64,
) -> R<FunctionImportExecOutcome> {
    run_jni_profile(
        consumer,
        consumer_base,
        provider,
        provider_base,
        Call::StaticJni(argument, ProviderKernel::ArgumentPlusSeven),
        budget,
    )
}

fn run_jni_profile(
    consumer: &[u8],
    consumer_base: u64,
    provider: &[u8],
    provider_base: u64,
    call: Call,
    budget: u64,
) -> R<FunctionImportExecOutcome> {
    check_budget(budget)?;
    let entry = entry_addr(consumer, consumer_base, JNI_FUNCTION_IMPORT_SYMBOL)?;
    let plan = plan_jni_function_import_pair(consumer, consumer_base, provider, provider_base)
        .map_err(FunctionImportExecError::Plan)?;
    let memory = map_jni_function_import_pair(consumer, consumer_base, provider, provider_base)
        .map_err(FunctionImportExecError::Map)?;
    run_verified(memory, entry, plan, call, budget)
}

fn run_verified(
    mut memory: GuestMemory,
    entry: u64,
    plan: FunctionImportPlan,
    call: Call,
    budget: u64,
) -> R<FunctionImportExecOutcome> {
    let path = verified_path(
        &memory,
        entry,
        plan.got_addr,
        plan.function_addr,
        call.kernel(),
    )?;

    // A colliding input placement fails rather than sharing code/data with the
    // private aligned stack. The RET sentinel is observed without fetching it.
    memory
        .map(STACK_BASE, STACK_BYTES, Perms::READ_WRITE, &[])
        .map_err(Memory)?;
    let mut cpu = CpuState::default();
    cpu.set_pc(entry)
        .map_err(|_| Bad("unaligned consumer entry"))?;
    call.init(&mut cpu);
    cpu.write(sp(), CpuWidth::X64, STACK_TOP);
    cpu.write(x(30), CpuWidth::X64, RETURN_PC);
    for reg in 19..=29 {
        cpu.write(x(reg), CpuWidth::X64, saved_value(reg));
    }

    for (retired, pc) in path.into_iter().enumerate() {
        if cpu.pc() != pc {
            return Err(Bad("the next guest PC left the admitted call path"));
        }
        if retired as u64 == budget {
            return Err(Machine(MachineError::BudgetExhausted {
                retired: budget,
                pc,
            }));
        }
        // Before the provider produces W0, X0/X1 are untouched for the JNI
        // variant. X1 and the zero-extended W2 must remain unchanged even
        // after the provider writes the result into W0.
        if !call.inputs_unchanged(&cpu, retired <= 7) {
            return Err(Bad("argument registers changed on the admitted path"));
        }
        if retired == 7
            && (cpu.read(sp(), CpuWidth::X64) != STACK_TOP - FRAME
                || cpu.read(x(30), CpuWidth::X64) != path[9]
                || cpu.read(x(16), CpuWidth::X64) != plan.got_addr
                || cpu.read(x(17), CpuWidth::X64) != plan.function_addr)
        {
            return Err(Bad("PLT transfer did not preserve the provider call frame"));
        }
        let state = guest_machine::step(&mut cpu, &mut memory, RETURN_PC).map_err(Machine)?;
        let want = if retired + 1 == STEPS {
            StepOutcome::Returned
        } else {
            StepOutcome::Continue
        };
        if state != want {
            return Err(Bad("guest returned at an unexpected instruction"));
        }
    }
    if cpu.pc() != RETURN_PC
        || cpu.read(sp(), CpuWidth::X64) != STACK_TOP
        || cpu.read(x(30), CpuWidth::X64) != RETURN_PC
        || (19..=29).any(|r| cpu.read(x(r), CpuWidth::X64) != saved_value(r))
        || !call.inputs_unchanged(&cpu, false)
    {
        return Err(Bad("consumer did not restore the caller's state"));
    }

    let value = u32::try_from(cpu.read(x(0), CpuWidth::X64))
        .map_err(|_| Bad("unexpected high bits in W0 result"))?;
    if let Call::StaticJni(argument, ProviderKernel::ArgumentPlusSeven) = call
        && value != argument.wrapping_add(7) as u32
    {
        return Err(Bad("guest W0 does not match 32-bit argument arithmetic"));
    }
    Ok(FunctionImportExecOutcome {
        value,
        guest_steps: STEPS as u64,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const C: &[u8] = include_bytes!("../fixtures/arm_function_import/libconsumer.so");
    const P42: &[u8] = include_bytes!("../fixtures/arm_function_import/libprovider42.so");
    const P99: &[u8] = include_bytes!("../fixtures/arm_function_import/libprovider99.so");
    const BIASES: [(u64, u64); 2] = [(0x4000_0000, 0x4010_0000), (0x4030_0000, 0x4020_0000)];

    #[test]
    fn executes_real_plt_and_provider_at_both_placement_orders() {
        for (cb, pb) in BIASES {
            for (provider, value) in [(P42, 42), (P99, 99)] {
                let got = run_function_import(C, cb, provider, pb, 12).unwrap();
                assert_eq!(
                    got,
                    FunctionImportExecOutcome {
                        value,
                        guest_steps: 12
                    }
                );
            }
        }
    }

    #[test]
    fn budget_stops_at_the_final_consumer_ret_not_the_provider_ret() {
        for (cb, pb) in BIASES {
            for provider in [P42, P99] {
                let err = run_function_import(C, cb, provider, pb, 11).unwrap_err();
                assert!(
                    matches!(err, Machine(MachineError::BudgetExhausted { retired: 11, pc })
                        if pc == cb + 0x1026c),
                    "{err:?}"
                );
            }
        }
    }

    fn with_word(b: &[u8], at: usize, word: u32) -> Vec<u8> {
        let mut changed = b.to_vec();
        changed[at..at + 4].copy_from_slice(&word.to_le_bytes());
        changed
    }

    #[test]
    fn preflight_rejects_wrong_plt_stack_or_provider_code_before_first_step() {
        let (cb, pb) = BIASES[0];
        for (at, word) in [
            (0x260, 0x94000004), // BL to PLT0
            (0x25c, 0xf90003fe), // store LR to [SP] not [SP,#8]
            (0x294, 0xf941c211), // load from a different GOT slot
            (0x29c, 0xd61f0200), // BR X16 instead of X17
        ] {
            let bad = with_word(C, at, word);
            let error = run_function_import(&bad, cb, P42, pb, 0).unwrap_err();
            assert!(matches!(error, Bad(_)), "{error:?}");
        }
        let bad = with_word(P42, 0x200, 0xd65f0220); // provider RET X17, not X30
        let error = run_function_import(C, cb, &bad, pb, 0).unwrap_err();
        assert!(matches!(error, Bad(_)), "{error:?}");
    }

    // The checked-in consumer is the exact native ELF packaged in the
    // signed fixture. Provider bytes are shared unchanged with the older gate.
    const JNI_C: &[u8] = include_bytes!("../fixtures/signed_jni_plt/libconsumer.so");

    #[test]
    fn exact_jni_export_executes_both_providers_without_jni_handles() {
        for (cb, pb) in BIASES {
            for (provider, value) in [(P42, 42), (P99, 99)] {
                for argument in [37, -1, i32::MIN] {
                    let actual =
                        run_jni_function_import(JNI_C, cb, provider, pb, argument, 12).unwrap();
                    assert_eq!(
                        actual,
                        FunctionImportExecOutcome {
                            // The fixture puts these literal bits in W0; the
                            // result does not depend on the incoming W2.
                            value,
                            guest_steps: 12,
                        }
                    );
                }
            }
        }
    }

    const ARG_PROVIDER: &[u8] = include_bytes!("../fixtures/signed_click_arg_jni/libprovider.so");

    #[test]
    fn same_jni_elf_pair_computes_different_w2_values_and_wraps() {
        for (cb, pb) in BIASES {
            for (argument, expected) in [
                (1, 8),
                (2, 9),
                (-8, -1),
                (i32::MIN, -2_147_483_641),
                (i32::MAX, -2_147_483_642),
            ] {
                let proof =
                    run_jni_argument_import(JNI_C, cb, ARG_PROVIDER, pb, argument, 12).unwrap();
                assert_eq!(
                    proof,
                    FunctionImportExecOutcome {
                        value: expected as u32,
                        guest_steps: 12,
                    }
                );
            }
        }
    }

    #[test]
    fn jni_argument_mode_preserves_precise_caller_return_budget() {
        for (cb, pb) in BIASES {
            for argument in [1, 2, i32::MAX] {
                for budget in 0..12 {
                    let error =
                        run_jni_argument_import(JNI_C, cb, ARG_PROVIDER, pb, argument, budget)
                            .unwrap_err();
                    assert!(
                        matches!(error, Machine(MachineError::BudgetExhausted { retired, pc })
                        if retired == budget && (budget != 11 || pc == cb + 0x1028c)),
                        "{error:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn fixed_output_and_argument_modes_cannot_use_each_others_providers() {
        let (cb, pb) = BIASES[0];
        assert!(matches!(
            run_jni_function_import(JNI_C, cb, ARG_PROVIDER, pb, 1, 0),
            Err(Bad(_))
        ));
        assert!(matches!(
            run_jni_argument_import(JNI_C, cb, P42, pb, 1, 0),
            Err(Bad(_))
        ));
        // These different width/source/immediate operands still encode legal
        // ARM instructions, but are outside the explicitly admitted fixture.
        for opcode in [0x9100_1c40, 0x1100_1c60, 0x1100_2040] {
            let other = with_word(ARG_PROVIDER, 0x1fc, opcode);
            assert!(matches!(
                run_jni_argument_import(JNI_C, cb, &other, pb, 1, 0),
                Err(Bad(_))
            ));
        }
    }

    #[test]
    fn jni_budget_is_twelve_including_the_final_consumer_return() {
        for (cb, pb) in BIASES {
            for provider in [P42, P99] {
                let error = run_jni_function_import(JNI_C, cb, provider, pb, 37, 11).unwrap_err();
                assert!(
                    matches!(error, Machine(MachineError::BudgetExhausted { retired: 11, pc })
                        if pc == cb + 0x1028c),
                    "{error:?}",
                );
            }
        }
    }

    #[test]
    fn static_jni_register_bits_sign_and_zero_placeholders_are_exact() {
        for (argument, bits) in [(37, 37), (-1, 0xffff_ffff), (i32::MIN, 0x8000_0000)] {
            let mut cpu = CpuState::default();
            Call::StaticJni(argument, ProviderKernel::Literal).init(&mut cpu);
            assert_eq!(cpu.read(x(0), CpuWidth::X64), 0);
            assert_eq!(cpu.read(x(1), CpuWidth::X64), 0);
            assert_eq!(cpu.read(x(2), CpuWidth::X64), bits);
            assert!(
                Call::StaticJni(argument, ProviderKernel::Literal).inputs_unchanged(&cpu, true)
            );
        }
    }

    #[test]
    fn jni_wrapper_rejects_an_otherwise_identical_legacy_caller() {
        let (cb, pb) = BIASES[0];
        let error = run_jni_function_import(C, cb, P42, pb, 37, 12).unwrap_err();
        assert!(matches!(
            error,
            FunctionImportExecError::Symbol(SymbolError::NotFound)
        ));
    }

    #[test]
    fn zero_budget_does_not_retire_the_prologue() {
        let (cb, pb) = BIASES[0];
        let err = run_function_import(C, cb, P42, pb, 0).unwrap_err();
        assert!(
            matches!(err, Machine(MachineError::BudgetExhausted { retired: 0, pc })
            if pc == cb + 0x10258)
        );
    }
}
