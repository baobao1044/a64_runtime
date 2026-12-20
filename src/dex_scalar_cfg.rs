//! A verified control-flow runner for zero- or one-argument integer DEX methods.
//! No object model, general method invocation, handlers, or Android services.
use crate::dex_decode::{self, Compare, DecodedMethod, Math, Op, Register, ValueKind};
use std::{collections::VecDeque, error::Error, fmt};

const MAX_ANALYSIS_CELLS: usize = 262_144;
const MAX_ANALYSIS_WORK: usize = 1_048_576;
const MAX_FUEL: u64 = 1_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScalarError {
    Decode(dex_decode::DecodeError),
    AnalysisLimit,
    ArgumentMode,
    Unsupported { pc: usize, opcode: u8 },
    Uninitialized { pc: usize, register: u16 },
    FellOff { pc: usize },
    Fuel { pc: usize },
}

impl fmt::Display for ScalarError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "scalar DEX CFG: {self:?}")
    }
}
impl Error for ScalarError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScalarRun {
    pub value: i32,
    pub guest_steps: u64,
}

/// Structurally valid, with all reachable register reads proven initialized
/// along every incoming control path. The verified code is immutable.
#[derive(Debug)]
pub struct ScalarProgram {
    method: DecodedMethod,
    input_register: Option<usize>,
}

fn idx(r: Register) -> usize {
    usize::from(r.index())
}

fn checked(op: Op) -> Option<([Option<Register>; 2], Option<Register>)> {
    use Op::*;
    match op {
        Nop | Goto { .. } => Some(([None, None], None)),
        Const { dst, .. } => Some(([None, None], Some(dst))),
        Move {
            kind: ValueKind::Scalar,
            dst,
            src,
        }
        | AddLiteral { dst, src, .. } => Some(([Some(src), None], Some(dst))),
        Math {
            dst, left, right, ..
        } => Some(([Some(left), Some(right)], Some(dst))),
        IfZero { reg, .. }
        | Return {
            kind: ValueKind::Scalar,
            src: reg,
        } => Some(([Some(reg), None], None)),
        IfEqual { left, right, .. } => Some(([Some(left), Some(right)], None)),
        IfCompare { left, right, .. } => Some(([Some(left), right], None)),
        _ => None,
    }
}

impl ScalarProgram {
    pub fn build(registers: u16, code: &[u16]) -> Result<Self, ScalarError> {
        Self::verify(registers, code, None)
    }

    /// DEX passes its single i32 argument in the final register.
    pub fn verify_unary(registers: u16, code: &[u16]) -> Result<Self, ScalarError> {
        let input = registers.checked_sub(1).ok_or(ScalarError::ArgumentMode)?;
        Self::verify(registers, code, Some(usize::from(input)))
    }

    fn verify(
        registers: u16,
        code: &[u16],
        input_register: Option<usize>,
    ) -> Result<Self, ScalarError> {
        let method = dex_decode::decode(registers, code).map_err(ScalarError::Decode)?;
        let count = method.instructions().len();
        let width = usize::from(registers);
        if count
            .checked_mul(width.max(1))
            .filter(|&n| n <= MAX_ANALYSIS_CELLS)
            .is_none()
        {
            return Err(ScalarError::AnalysisLimit);
        }
        let mut indexes = vec![None; method.code_units()];
        for (i, ins) in method.instructions().iter().enumerate() {
            indexes[ins.pc] = Some(i);
            if checked(ins.op).is_none() {
                return Err(ScalarError::Unsupported {
                    pc: ins.pc,
                    opcode: ins.opcode,
                });
            }
        }
        let mut incoming = vec![None::<Vec<bool>>; count];
        let mut queued = vec![false; count];
        let mut work = VecDeque::from([0]);
        let mut entry = vec![false; width];
        if let Some(reg) = input_register {
            entry[reg] = true;
        }
        incoming[0] = Some(entry);
        queued[0] = true;
        let mut work_cost = 0usize;
        while let Some(i) = work.pop_front() {
            queued[i] = false;
            work_cost = work_cost
                .checked_add(width.max(1))
                .filter(|&n| n <= MAX_ANALYSIS_WORK)
                .ok_or(ScalarError::AnalysisLimit)?;
            let ins = method.instructions()[i];
            let mut out = incoming[i].clone().expect("queued state");
            if let Some(dst) = checked(ins.op).expect("profile").1 {
                out[idx(dst)] = true;
            }
            let successors = match ins.op {
                Op::Return { .. } => [None, None],
                Op::Goto { target } => [Some(target), None],
                Op::IfZero { target, .. }
                | Op::IfEqual { target, .. }
                | Op::IfCompare { target, .. } => [Some(ins.next_pc), Some(target)],
                _ => [Some(ins.next_pc), None],
            };
            for pc in successors.into_iter().flatten() {
                let j = indexes
                    .get(pc)
                    .copied()
                    .flatten()
                    .ok_or(ScalarError::FellOff { pc: ins.pc })?;
                let mut changed = false;
                if let Some(old) = &mut incoming[j] {
                    for (known, &from) in old.iter_mut().zip(&out) {
                        if *known && !from {
                            *known = false;
                            changed = true;
                        }
                    }
                } else {
                    incoming[j] = Some(out.clone());
                    changed = true;
                }
                if changed && !queued[j] {
                    work.push_back(j);
                    queued[j] = true;
                }
            }
        }
        for (ins, status) in method.instructions().iter().zip(&incoming) {
            if let Some(state) = status {
                for r in checked(ins.op).expect("profile").0.into_iter().flatten() {
                    if !state[idx(r)] {
                        return Err(ScalarError::Uninitialized {
                            pc: ins.pc,
                            register: r.index(),
                        });
                    }
                }
            }
        }
        Ok(Self {
            method,
            input_register,
        })
    }

    pub fn run(&self, budget: u64) -> Result<ScalarRun, ScalarError> {
        self.run_with_input(None, budget)
    }

    pub fn run_unary(&self, input: i32, budget: u64) -> Result<ScalarRun, ScalarError> {
        self.run_with_input(Some(input), budget)
    }

    fn run_with_input(&self, input: Option<i32>, budget: u64) -> Result<ScalarRun, ScalarError> {
        if input.is_some() != self.input_register.is_some() {
            return Err(ScalarError::ArgumentMode);
        }
        let mut regs = vec![0i32; usize::from(self.method.registers())];
        if let (Some(reg), Some(value)) = (self.input_register, input) {
            regs[reg] = value;
        }
        let mut pc = 0;
        let mut spent = 0;
        loop {
            let ins = self
                .method
                .instruction_at(pc)
                .ok_or(ScalarError::FellOff { pc })?;
            if spent == budget.min(MAX_FUEL) {
                return Err(ScalarError::Fuel { pc });
            }
            spent += 1;
            pc = ins.next_pc;
            match ins.op {
                Op::Nop => {}
                Op::Const { dst, value } => regs[idx(dst)] = value,
                Op::Move { dst, src, .. } => regs[idx(dst)] = regs[idx(src)],
                Op::Math {
                    kind,
                    dst,
                    left,
                    right,
                } => {
                    let x = regs[idx(left)];
                    let y = regs[idx(right)];
                    regs[idx(dst)] = match kind {
                        Math::Add => x.wrapping_add(y),
                        Math::Sub => x.wrapping_sub(y),
                        Math::Mul => x.wrapping_mul(y),
                    };
                }
                Op::AddLiteral { dst, src, value } => {
                    regs[idx(dst)] = regs[idx(src)].wrapping_add(value)
                }
                Op::Goto { target } => pc = target,
                Op::IfZero {
                    reg,
                    equals,
                    target,
                } => {
                    if (regs[idx(reg)] == 0) == equals {
                        pc = target;
                    }
                }
                Op::IfEqual {
                    left,
                    right,
                    equals,
                    target,
                } => {
                    if (regs[idx(left)] == regs[idx(right)]) == equals {
                        pc = target;
                    }
                }
                Op::IfCompare {
                    left,
                    right,
                    kind,
                    target,
                } => {
                    let x = regs[idx(left)];
                    let y = right.map_or(0, |r| regs[idx(r)]);
                    let take = match kind {
                        Compare::Lt => x < y,
                        Compare::Ge => x >= y,
                        Compare::Gt => x > y,
                        Compare::Le => x <= y,
                    };
                    if take {
                        pc = target;
                    }
                }
                Op::Return { src, .. } => {
                    return Ok(ScalarRun {
                        value: regs[idx(src)],
                        guest_steps: spent,
                    });
                }
                _ => {
                    return Err(ScalarError::Unsupported {
                        pc: ins.pc,
                        opcode: ins.opcode,
                    });
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_incoming_path_must_initialize_the_register() {
        // const/4 v0, 0; if-eqz v0, +3 (pc 4); const/4 v1, 1; return v1.
        let code = [0x0012, 0x0038, 3, 0x1112, 0x010f];
        assert_eq!(
            ScalarProgram::build(2, &code).unwrap_err(),
            ScalarError::Uninitialized { pc: 4, register: 1 }
        );
    }

    #[test]
    fn distinct_success_paths_share_the_join_and_charge_accurate_fuel() {
        // const/4 v0, 0; if-eqz v0, +4; const/4 v1, 1; goto +2;
        // const/4 v1, 2; return v1.
        let code = [0x0012, 0x0038, 4, 0x1112, 0x0228, 0x2112, 0x010f];
        let program = ScalarProgram::build(2, &code).unwrap();
        assert_eq!(
            program.run(4),
            Ok(ScalarRun {
                value: 2,
                guest_steps: 4
            })
        );
        assert_eq!(program.run(3), Err(ScalarError::Fuel { pc: 6 }));
    }

    #[test]
    fn unary_program_reads_only_the_final_entry_register() {
        // add-int/lit8 v0, v1, 7; return v0. Only v1 is initialized.
        let code = [0x00d8, 0x0701, 0x000f];
        let program = ScalarProgram::verify_unary(2, &code).unwrap();
        for input in [35i32, -20, i32::MAX] {
            assert_eq!(
                program.run_unary(input, 2),
                Ok(ScalarRun {
                    value: input.wrapping_add(7),
                    guest_steps: 2
                })
            );
        }
        assert_eq!(program.run_unary(35, 1), Err(ScalarError::Fuel { pc: 2 }));
        assert_eq!(program.run(2), Err(ScalarError::ArgumentMode));
        assert!(matches!(
            ScalarProgram::build(2, &code),
            Err(ScalarError::Uninitialized { pc: 0, register: 1 })
        ));
        assert!(matches!(
            ScalarProgram::verify_unary(2, &[0x000f]),
            Err(ScalarError::Uninitialized { pc: 0, register: 0 })
        ));
        assert!(matches!(
            ScalarProgram::verify_unary(0, &[0x000f]),
            Err(ScalarError::ArgumentMode)
        ));
        let no_args = ScalarProgram::build(1, &[0x0012, 0x000f]).unwrap();
        assert_eq!(no_args.run_unary(42, 2), Err(ScalarError::ArgumentMode));
    }

    #[test]
    fn refuses_reference_dispatch_and_fallthrough() {
        assert_eq!(
            ScalarProgram::build(1, &[0x0012]).unwrap_err(),
            ScalarError::FellOff { pc: 0 }
        );
        assert!(matches!(
            ScalarProgram::build(1, &[0x000e]),
            Err(ScalarError::Unsupported { .. })
        ));
    }
}
