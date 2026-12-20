//! Step-bounded, one-register AArch64 subset interpreter used as a reference
//! for the native backend. The instruction pointer is an index, not a byte PC.

use crate::{Op, RunError};

/// Run from instruction 0 with `initial` in X0. Each instruction, including
/// RET and conditional branches (whether taken or not), costs one unit.
/// A final RET and valid branch targets are required even in unreachable code.
pub fn run(ops: &[Op], initial: u64, budget: u64) -> Result<u64, RunError> {
    if !matches!(ops.last(), Some(Op::Ret))
        || ops
            .iter()
            .any(|op| matches!(op, Op::Cbnz(t) if *t >= ops.len()))
    {
        return Err(RunError::InvalidProgram);
    }
    let mut x0 = initial;
    let mut remaining = budget;
    let mut pc = 0;
    loop {
        let op = ops.get(pc).ok_or(RunError::InvalidProgram)?;
        if remaining == 0 {
            return Err(RunError::Budget);
        }
        remaining -= 1;
        match op {
            Op::Mov(n) => x0 = *n,
            Op::Add(n) => x0 = x0.wrapping_add(*n),
            Op::Sub(n) => x0 = x0.wrapping_sub(*n),
            Op::Cbnz(target) if x0 != 0 => {
                pc = *target;
                continue;
            }
            Op::Cbnz(_) => {}
            Op::Ret => return Ok(x0),
        }
        pc += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Op::{Add, Cbnz, Mov, Ret, Sub};

    #[test]
    fn exact_budget_includes_return() {
        assert_eq!(run(&[Ret], 42, 1).ok(), Some(42));
        assert!(matches!(run(&[Ret], 42, 0), Err(RunError::Budget)));
        assert!(matches!(run(&[Add(3), Ret], 39, 1), Err(RunError::Budget)));
    }

    #[test]
    fn arithmetic_wraps_at_64_bits() {
        assert_eq!(run(&[Add(1), Ret], u64::MAX, 2).ok(), Some(0));
        assert_eq!(run(&[Mov(0), Sub(1), Ret], 99, 3).ok(), Some(u64::MAX));
    }

    #[test]
    fn conditional_branch_uses_absolute_index_and_costs_a_step() {
        let ops = [Cbnz(2), Mov(7), Ret];
        assert_eq!(run(&ops, 5, 2).ok(), Some(5));
        assert_eq!(run(&ops, 0, 3).ok(), Some(7));
        assert!(matches!(run(&ops, 0, 2), Err(RunError::Budget)));
    }

    #[test]
    fn backward_branch_and_self_loop() {
        let countdown = [Sub(1), Cbnz(0), Ret];
        assert_eq!(run(&countdown, 3, 7).ok(), Some(0));
        assert!(matches!(run(&countdown, 3, 6), Err(RunError::Budget)));
        assert!(matches!(run(&[Cbnz(0), Ret], 1, 20), Err(RunError::Budget)));
    }

    #[test]
    fn invalid_branches_empty_and_fallthrough_are_errors() {
        assert!(matches!(run(&[], 0, 2), Err(RunError::InvalidProgram)));
        assert!(matches!(
            run(&[Cbnz(2), Ret], 0, 2),
            Err(RunError::InvalidProgram)
        ));
        assert!(matches!(
            run(&[Add(1)], 1, 2),
            Err(RunError::InvalidProgram)
        ));
        assert!(matches!(
            run(&[Ret, Mov(2)], 1, 2),
            Err(RunError::InvalidProgram)
        ));
    }
}
