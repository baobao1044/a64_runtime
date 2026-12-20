//! Differential migration guard for the legacy VM's existing valid scalar
//! subset. Uses decoded instructions to drive a small independent test runner;
//! production `dex_vm::run` is unchanged and provides the comparison.

use a64_runtime::{
    dex_decode::{DecodedMethod, Math, Op, Register, ValueKind, decode},
    dex_vm::{self, DexVmError},
};

fn read(registers: &[Option<i32>], reg: Register, pc: usize) -> Result<i32, DexVmError> {
    registers[usize::from(reg.index())].ok_or(DexVmError::Uninitialized {
        pc,
        register: u8::try_from(reg.index()).expect("legacy register operand range"),
    })
}

fn execute_from_shared_decode(method: &DecodedMethod, budget: u64) -> Result<i32, DexVmError> {
    let mut regs = vec![None; usize::from(method.registers())];
    let mut pc = 0;
    let mut fuel = budget.min(dex_vm::MAX_STEPS);
    loop {
        // Fetch happens first, including after an ordinary op falls off the end.
        let insn = method.instruction_at(pc).ok_or(DexVmError::FellOffEnd)?;
        fuel = fuel
            .checked_sub(1)
            .ok_or(DexVmError::BudgetExhausted { pc })?;
        let (dst, value) = match insn.op {
            Op::Const { dst, value } => (dst, value),
            Op::Move {
                kind: ValueKind::Scalar,
                dst,
                src,
            } => (dst, read(&regs, src, pc)?),
            Op::Math {
                kind,
                dst,
                left,
                right,
            } => {
                let a = read(&regs, left, pc)?;
                let b = read(&regs, right, pc)?;
                let value = match kind {
                    Math::Add => a.wrapping_add(b),
                    Math::Sub => a.wrapping_sub(b),
                    Math::Mul => a.wrapping_mul(b),
                };
                (dst, value)
            }
            Op::AddLiteral { dst, src, value } => (dst, read(&regs, src, pc)?.wrapping_add(value)),
            Op::Goto { target } => {
                pc = target;
                continue;
            }
            Op::IfZero {
                reg,
                equals,
                target,
            } => {
                pc = if (read(&regs, reg, pc)? == 0) == equals {
                    target
                } else {
                    insn.next_pc
                };
                continue;
            }
            Op::Nop => {
                pc = insn.next_pc;
                continue;
            }
            Op::Return {
                kind: ValueKind::Scalar,
                src,
            } => return read(&regs, src, pc),
            unexpected => panic!("test owns only legacy scalar valid bytecode: {unexpected:?}"),
        };
        regs[usize::from(dst.index())] = Some(value);
        pc = insn.next_pc;
    }
}

fn assert_layout(method: &DecodedMethod, words: usize, boundaries: &[usize]) {
    assert_eq!(method.code_units(), words);
    assert_eq!(method.instructions().len(), boundaries.len());
    for (i, &start) in boundaries.iter().enumerate() {
        let end = boundaries.get(i + 1).copied().unwrap_or(words);
        let insn = method.instruction_at(start).unwrap();
        assert_eq!((insn.pc, insn.next_pc), (start, end));
        for operand in start + 1..end {
            assert_eq!(method.instruction_at(operand), None, "operand at {operand}");
        }
    }
    assert_eq!(method.instruction_at(words), None);
}

fn compare_all_budgets(
    regs: u16,
    code: &[u16],
    program: &DecodedMethod,
    trace: &[usize],
    expected: i32,
) {
    for (budget, &pc) in trace.iter().enumerate() {
        let budget = budget as u64;
        let expected = Err(DexVmError::BudgetExhausted { pc });
        assert_eq!(execute_from_shared_decode(program, budget), expected);
        assert_eq!(dex_vm::run(regs, code, budget), expected);
    }
    for budget in trace.len() as u64..=trace.len() as u64 + 1 {
        assert_eq!(execute_from_shared_decode(program, budget), Ok(expected));
        assert_eq!(dex_vm::run(regs, code, budget), Ok(expected));
    }
}

#[test]
fn matches_legacy_signed_constants_wrapping_arithmetic_and_pc_widths() {
    let code = [
        0xc012, // const/4 v0,-4
        0x0113, 0xfed4, // const/16 v1,-300
        0x0214, 0xffff, 0x7fff, // const v2,i32::MAX
        0x2301, // move v3,v2
        0x0390, 0x0003, // add-int v3,v3,v0
        0x0391, 0x0103, // sub-int v3,v3,v1
        0x0392, 0x0003, // mul-int v3,v3,v0
        0x03d8, 0xf903, // add-int/lit8 v3,v3,-7
        0x0000, // nop
        0x030f, // return v3
    ];
    let program = decode(4, &code).unwrap();
    let trace = [0, 1, 3, 6, 7, 9, 11, 13, 15, 16];
    assert_layout(&program, code.len(), &trace);
    let expected = i32::MAX
        .wrapping_add(-4)
        .wrapping_sub(-300)
        .wrapping_mul(-4)
        .wrapping_add(-7);
    compare_all_budgets(4, &code, &program, &trace, expected);
}

#[test]
fn matches_legacy_for_all_goto_widths_backedges_and_untaken_branches() {
    let code = [
        0x3012, // 0: const/4 v0,3
        0x0228, // 1: goto +2
        0x7012, // 2: skipped
        0x0029, 3, // 3: goto/16 +3
        0, // 5: skipped
        0x002a, 4, 0, // 6: goto/32 +4
        0, // 9: skipped
        0x00d8, 0xff00, // 10: add-int/lit8 v0,v0,-1
        0x0039, 0xfffe, // 12: if-nez v0,-2 (taken twice, then falls through)
        0x0038, 3,      // 14: if-eqz v0,+3
        0x7012, // 16: skipped
        0x000f, // 17: return v0
    ];
    let program = decode(1, &code).unwrap();
    assert_layout(
        &program,
        code.len(),
        &[0, 1, 2, 3, 5, 6, 9, 10, 12, 14, 16, 17],
    );
    let trace = [0, 1, 3, 6, 10, 12, 10, 12, 10, 12, 14, 17];
    compare_all_budgets(1, &code, &program, &trace, 0);
}

#[test]
fn matches_legacy_zero_register_self_loop_and_fetch_before_fuel() {
    let forever = [0x002a, 0, 0]; // legal goto/32 self-loop, no register operands
    let program = decode(0, &forever).unwrap();
    assert_layout(&program, forever.len(), &[0]);
    for budget in [0, 1] {
        assert_eq!(
            execute_from_shared_decode(&program, budget),
            Err(DexVmError::BudgetExhausted { pc: 0 })
        );
        assert_eq!(
            execute_from_shared_decode(&program, budget),
            dex_vm::run(0, &forever, budget)
        );
    }
    // If the hard cap regresses, this method still terminates on its own after
    // just over one million instructions; the test never needs an endless run.
    let finite = [
        0x0014, 0xa121, 0x0007, 0x00d8, 0xff00, 0x0039, 0xfffe, 0x000f,
    ];
    let program = decode(1, &finite).unwrap();
    let exhausted = Err(DexVmError::BudgetExhausted { pc: 5 });
    assert_eq!(execute_from_shared_decode(&program, u64::MAX), exhausted);
    assert_eq!(dex_vm::run(1, &finite, u64::MAX), exhausted);
    let no_return = [0x0000]; // structurally valid nop, no valid next instruction
    let program = decode(0, &no_return).unwrap();
    assert_eq!(
        execute_from_shared_decode(&program, 1),
        Err(DexVmError::FellOffEnd)
    );
    assert_eq!(
        execute_from_shared_decode(&program, 1),
        dex_vm::run(0, &no_return, 1)
    );
}
