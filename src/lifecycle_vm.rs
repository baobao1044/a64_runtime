//! Minimal Dalvik lifecycle runner for the bundled first-party launcher fixture.
//! This accepts exactly one superclass invocation followed by return-void. The
//! caller resolves the expected framework method in the *same DEX* before run.
//! Host stubs perform no Android service, UI, I/O, native or Java execution.

use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Constructor,
    OnCreate,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LifecycleVmError {
    InvalidFrame { registers: u16, incoming: u16 },
    InvalidLength { units: usize },
    UnexpectedInvoke { opcode: u8 },
    WrongMethod { expected: u16, actual: u16 },
    InvalidArguments,
    InvalidReturn { word: u16 },
    BudgetExhausted { pc: usize },
}

impl fmt::Display for LifecycleVmError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "lifecycle VM: {self:?}")
    }
}

impl std::error::Error for LifecycleVmError {}

// Symbolic references only. The supported methods cannot create, access, or
// export objects. In particular, a numeric DEX method ID is never a host address.
struct ActivityRef;
struct SavedInstanceState;
fn activity_init(_: &ActivityRef) {}
fn activity_on_create(_: &ActivityRef, _: &SavedInstanceState) {}

/// Verify the complete straight-line method, then execute with one fuel unit
/// per instruction (invoke consumes one, not three; return consumes one).
/// `super_method` is the DEX method ID of Activity.<init>()V or
/// Activity.onCreate(Bundle)V resolved by the caller for `phase`.
pub fn run(
    phase: Phase,
    registers: u16,
    incoming: u16,
    code: &[u16],
    super_method: u16,
    mut budget: u64,
) -> Result<(), LifecycleVmError> {
    use LifecycleVmError::*;

    let (expected_opcode, arity): (u8, u16) = match phase {
        Phase::Constructor => (0x70, 1), // invoke-direct, superclass constructor
        Phase::OnCreate => (0x6f, 2),    // invoke-super, superclass onCreate
    };
    if incoming != arity || registers < incoming {
        return Err(InvalidFrame {
            registers,
            incoming,
        });
    }
    // The only legal program occupies four code units. Reject both truncated
    // programs and any hidden/unreachable suffix before executing anything.
    let &[invoke, method, packed, ret] = code else {
        return Err(InvalidLength { units: code.len() });
    };
    if invoke as u8 != expected_opcode {
        return Err(UnexpectedInvoke {
            opcode: invoke as u8,
        });
    }
    if method != super_method {
        return Err(WrongMethod {
            expected: super_method,
            actual: method,
        });
    }

    // Dalvik format 35c: A|G|op BBBB F|E|D|C. The incoming words occupy
    // the frame tail; p0 and p1 need not be v0 and v1 when locals exist.
    // The fixture subset only admits canonical zeroes in unused operand slots.
    let p0 = registers - incoming;
    let c = packed & 0xf;
    let d = (packed >> 4) & 0xf;
    let expected_d = if arity == 2 { registers - 1 } else { 0 };
    if (invoke >> 12) != arity
        || ((invoke >> 8) & 0xf) != 0
        || c != p0
        || d != expected_d
        || (packed >> 8) != 0
    {
        return Err(InvalidArguments);
    }
    if ret != 0x000e {
        return Err(InvalidReturn { word: ret });
    }

    let mut charge = |pc| {
        budget = budget.checked_sub(1).ok_or(BudgetExhausted { pc })?;
        Ok::<(), LifecycleVmError>(())
    };
    charge(0)?;
    let receiver = ActivityRef;
    match phase {
        Phase::Constructor => activity_init(&receiver),
        Phase::OnCreate => activity_on_create(&receiver, &SavedInstanceState),
    }
    charge(3)?; // execute return-void
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{LifecycleVmError::*, Phase::*, *};

    // Encodings used in fixtures/launcher/build_fixture.py, with method IDs
    // supplied as the reader would resolve them.
    const CTOR: [u16; 4] = [0x1070, 5, 0, 0x000e];
    const CREATE: [u16; 4] = [0x206f, 6, 0x0010, 0x000e];

    #[test]
    fn both_fixture_shapes_run() {
        assert_eq!(run(Constructor, 1, 1, &CTOR, 5, 2), Ok(()));
        assert_eq!(run(OnCreate, 2, 2, &CREATE, 6, u64::MAX), Ok(()));
    }

    #[test]
    fn parameter_identity_accounts_for_locals() {
        let mut code = CREATE;
        code[2] = 0xfe; // v14 and v15 for frame v0..v15
        assert_eq!(run(OnCreate, 16, 2, &code, 6, 2), Ok(()));
        assert_eq!(run(OnCreate, 16, 2, &CREATE, 6, 2), Err(InvalidArguments));
        // 35c cannot encode v16; wrapping the nibble must not succeed.
        code[2] = 0x0f;
        assert_eq!(run(OnCreate, 17, 2, &code, 6, 2), Err(InvalidArguments));
        code = CTOR;
        code[2] = 15;
        assert_eq!(run(Constructor, 16, 1, &code, 5, 2), Ok(()));
    }

    #[test]
    fn invalid_input_frame_is_not_executed() {
        for (regs, ins) in [(0, 2), (1, 2), (2, 3), (2, 1), (0, 0)] {
            assert_eq!(
                run(OnCreate, regs, ins, &CREATE, 6, 2),
                Err(InvalidFrame {
                    registers: regs,
                    incoming: ins
                })
            );
        }
        assert!(run(Constructor, u16::MAX, 1, &CTOR, 5, 2).is_err());
    }

    #[test]
    fn rejects_misbound_super_and_unexpected_dispatch() {
        assert_eq!(
            run(OnCreate, 2, 2, &CREATE, 5, 2),
            Err(WrongMethod {
                expected: 5,
                actual: 6
            })
        );
        for opcode in [0x6e, 0x70, 0x71, 0x74, 0x75, 0xff, 0x0e] {
            let mut code = CREATE;
            code[0] = 0x2000 | opcode;
            assert_eq!(
                run(OnCreate, 2, 2, &code, 6, 2),
                Err(UnexpectedInvoke {
                    opcode: opcode as u8
                })
            );
        }
        let mut code = CTOR;
        code[0] = 0x106f;
        assert!(run(Constructor, 1, 1, &code, 5, 2).is_err());
    }

    #[test]
    fn rejects_wrong_arity_register_order_and_padding() {
        for (first, args) in [
            (0x106f, 0x10),
            (0xf06f, 0x10),
            (0x216f, 0x10),
            (0x206f, 0x01),
            (0x206f, 0x00),
            (0x206f, 0x20),
            (0x206f, 0x110),
            (0x206f, 0x1010),
        ] {
            assert_eq!(
                run(OnCreate, 2, 2, &[first, 6, args, 0x000e], 6, 2),
                Err(InvalidArguments)
            );
        }
        assert_eq!(
            run(Constructor, 1, 1, &[0x1070, 5, 0x10, 0x000e], 5, 2),
            Err(InvalidArguments)
        );
    }

    #[test]
    fn rejects_missing_duplicate_or_trailing_instructions() {
        for end in 0..4 {
            assert_eq!(
                run(Constructor, 1, 1, &CTOR[..end], 5, 2),
                Err(InvalidLength { units: end })
            );
        }
        let twice = [0x1070, 5, 0, 0x1070, 5, 0, 0xe];
        assert_eq!(
            run(Constructor, 1, 1, &twice, 5, 3),
            Err(InvalidLength { units: 7 })
        );
        assert!(run(Constructor, 1, 1, &[0xe], 5, 2).is_err());
        assert!(run(Constructor, 1, 1, &[0x1070, 5, 0, 0xe, 0], 5, 2).is_err());
        for bad_return in [0, 0xf, 0x10e, 0x1070] {
            assert_eq!(
                run(Constructor, 1, 1, &[0x1070, 5, 0, bad_return], 5, 2),
                Err(InvalidReturn { word: bad_return })
            );
        }
    }

    #[test]
    fn fuel_counts_instructions_not_code_units() {
        for (phase, regs, code, method) in [(Constructor, 1, CTOR, 5), (OnCreate, 2, CREATE, 6)] {
            assert_eq!(
                run(phase, regs, regs, &code, method, 0),
                Err(BudgetExhausted { pc: 0 })
            );
            assert_eq!(
                run(phase, regs, regs, &code, method, 1),
                Err(BudgetExhausted { pc: 3 })
            );
            assert_eq!(run(phase, regs, regs, &code, method, 2), Ok(()));
        }
    }
}
