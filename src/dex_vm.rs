//! An integer-only Dalvik method interpreter. The guest has no handles to host
//! memory, files, or services. Input is one no-argument method's insns[],
//! already converted to little-endian DEX code units by the container reader.
//! Opcode formats: https://source.android.com/docs/core/runtime/dalvik-bytecode

use crate::dex_decode::{self, DecodeError, Op as DecodedOp, Register, ValueKind};
use std::fmt;

pub const MAX_CODE_UNITS: usize = dex_decode::MAX_CODE_UNITS;
pub const MAX_REGISTERS: u16 = dex_decode::MAX_REGISTERS;
pub const MAX_STEPS: u64 = 1_000_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DexVmError {
    CodeLimit,
    RegisterLimit,
    EmptyCode,
    Unsupported { pc: usize, opcode: u8 },
    Truncated { pc: usize },
    BadRegister { pc: usize, register: u8 },
    Uninitialized { pc: usize, register: u8 },
    Malformed { pc: usize },
    BadBranch { pc: usize, target: i64 },
    FellOffEnd,
    BudgetExhausted { pc: usize },
}

impl fmt::Display for DexVmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DEX VM: {self:?}")
    }
}
impl std::error::Error for DexVmError {}

#[derive(Clone, Copy)]
enum Op {
    Load(u8, i32),
    Move(u8, u8),
    Return(u8),
    Math(u8, u8, u8, u8),
    AddLit8(u8, u8, i8),
    Goto(usize),
    IfZero(u8, bool, usize),
    Nop,
}
#[derive(Clone, Copy)]
struct Insn {
    op: Op,
    next: usize,
}

fn unsupported_at(code: &[u16], pc: usize) -> DexVmError {
    match code.get(pc) {
        Some(&word) => DexVmError::Unsupported {
            pc,
            opcode: word as u8,
        },
        None => DexVmError::Malformed { pc },
    }
}

fn decode_error(code: &[u16], error: DecodeError) -> DexVmError {
    match error {
        DecodeError::EmptyCode => DexVmError::EmptyCode,
        DecodeError::CodeLimit => DexVmError::CodeLimit,
        DecodeError::RegisterLimit => DexVmError::RegisterLimit,
        DecodeError::Unsupported { pc, opcode } => DexVmError::Unsupported { pc, opcode },
        DecodeError::Truncated { pc } => DexVmError::Truncated { pc },
        DecodeError::BadRegister { pc, index } => match u8::try_from(index) {
            Ok(register) => DexVmError::BadRegister { pc, register },
            Err(_) => DexVmError::Malformed { pc }, // not encodable by a legacy opcode
        },
        DecodeError::Malformed { pc } => DexVmError::Malformed { pc },
        DecodeError::BadBranch { pc, target } => DexVmError::BadBranch { pc, target },
        // Defensive only: the legacy decoder rejects result consumers as
        // unsupported opcodes before any result or branch checks.
        DecodeError::MissingInvoke { pc } => unsupported_at(code, pc),
        DecodeError::BranchIntoResult { target, .. } => unsupported_at(code, target),
    }
}

fn validate(regs: u16, code: &[u16]) -> Result<Vec<Option<Insn>>, DexVmError> {
    let program =
        dex_decode::decode_legacy_integer(regs, code).map_err(|e| decode_error(code, e))?;
    // Preserve direct code-unit-PC fetch; operand slots remain empty. Lower
    // only the old scalar encodings, even if more share a structural IR form.
    let mut decoded = vec![None; code.len()];
    for insn in program.instructions() {
        let pc = insn.pc;
        let opcode = insn.opcode;
        let reg = |r: Register| u8::try_from(r.index()).map_err(|_| DexVmError::Malformed { pc });
        let op = match (opcode, insn.op) {
            (0x00, DecodedOp::Nop) => Op::Nop,
            (
                0x01,
                DecodedOp::Move {
                    kind: ValueKind::Scalar,
                    dst,
                    src,
                },
            ) => Op::Move(reg(dst)?, reg(src)?),
            (
                0x0f,
                DecodedOp::Return {
                    kind: ValueKind::Scalar,
                    src,
                },
            ) => Op::Return(reg(src)?),
            (0x12..=0x14, DecodedOp::Const { dst, value }) => Op::Load(reg(dst)?, value),
            (
                0x90..=0x92,
                DecodedOp::Math {
                    dst, left, right, ..
                },
            ) => Op::Math(opcode, reg(dst)?, reg(left)?, reg(right)?),
            (0xd8, DecodedOp::AddLiteral { dst, src, value }) => Op::AddLit8(
                reg(dst)?,
                reg(src)?,
                i8::try_from(value).map_err(|_| DexVmError::Malformed { pc })?,
            ),
            (0x28..=0x2a, DecodedOp::Goto { target }) => Op::Goto(target),
            (
                0x38 | 0x39,
                DecodedOp::IfZero {
                    reg: src,
                    equals,
                    target,
                },
            ) => Op::IfZero(reg(src)?, equals, target),
            _ => return Err(DexVmError::Unsupported { pc, opcode }),
        };
        decoded[pc] = Some(Insn {
            op,
            next: insn.next_pc,
        });
    }
    Ok(decoded)
}

fn get(regs: &[Option<i32>], r: u8, pc: usize) -> Result<i32, DexVmError> {
    regs[usize::from(r)].ok_or(DexVmError::Uninitialized { pc, register: r })
}

/// Validate the complete instruction stream then execute up to min(budget, MAX_STEPS)
/// instructions. Fetching a return consumes one step. Values are signed 32-bit
/// two's-complement integers. Registers start undefined, not zero-initialized.
/// This subset does not implement the Android verifier or Android framework.
pub fn run(registers: u16, code: &[u16], budget: u64) -> Result<i32, DexVmError> {
    let program = validate(registers, code)?;
    let mut regs = vec![None; usize::from(registers)];
    let mut pc = 0;
    let mut left = budget.min(MAX_STEPS);
    loop {
        let Insn { op, next } = program
            .get(pc)
            .and_then(|v| *v)
            .ok_or(DexVmError::FellOffEnd)?;
        if left == 0 {
            return Err(DexVmError::BudgetExhausted { pc });
        }
        left -= 1;
        match op {
            Op::Load(a, val) => regs[usize::from(a)] = Some(val),
            Op::Move(a, b) => regs[usize::from(a)] = Some(get(&regs, b, pc)?),
            Op::AddLit8(a, b, c) => {
                regs[usize::from(a)] = Some(get(&regs, b, pc)?.wrapping_add(i32::from(c)))
            }
            Op::Math(opcode, a, b, c) => {
                let b = get(&regs, b, pc)?;
                let c = get(&regs, c, pc)?;
                regs[usize::from(a)] = Some(match opcode {
                    0x90 => b.wrapping_add(c),
                    0x91 => b.wrapping_sub(c),
                    _ => b.wrapping_mul(c),
                });
            }
            Op::Return(a) => return get(&regs, a, pc),
            Op::Goto(dest) => {
                pc = dest;
                continue;
            }
            Op::IfZero(a, zero, dest) if (get(&regs, a, pc)? == 0) == zero => {
                pc = dest;
                continue;
            }
            Op::IfZero(..) | Op::Nop => {}
        }
        pc = next;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn arithmetic_fixture() {
        // const/4 v0,6; const/4 v1,7; mul-int v0,v0,v1; return v0
        let code = [0x6012, 0x7112, 0x0092, 0x0100, 0xf];
        assert_eq!(run(2, &code, 4), Ok(42));
        assert_eq!(run(2, &code, 3), Err(DexVmError::BudgetExhausted { pc: 4 }));
    }
    #[test]
    fn sign_extension_and_copy() {
        // v0=-8, v1=-32768, v2=v0+v1, v2-=128, move v3,v2
        let code = [
            0x8012, 0x0113, 0x8000, 0x0290, 0x0100, 0x02d8, 0x8002, 0x2301, 0x030f,
        ];
        assert_eq!(run(4, &code, 6), Ok(-32904));
    }
    #[test]
    fn wrapping_add_sub_mul() {
        let mut code = [0x0014, 0xffff, 0x7fff, 0x1112, 0x0090, 0x0100, 0x000f];
        assert_eq!(run(2, &code, 4), Ok(i32::MIN));
        code[1] = 0;
        code[2] = 0x8000;
        code[4] = 0x0091;
        assert_eq!(run(2, &code, 4), Ok(i32::MAX));
        code[3] = 0x2112;
        code[4] = 0x0092;
        assert_eq!(run(2, &code, 4), Ok(0));
    }
    #[test]
    fn read_before_write_and_register_limits() {
        assert_eq!(
            run(1, &[0xf], 1),
            Err(DexVmError::Uninitialized { pc: 0, register: 0 })
        );
        assert_eq!(
            run(1, &[0x1001, 0xf], 2),
            Err(DexVmError::BadRegister { pc: 0, register: 1 })
        );
        assert_eq!(
            run(0, &[0xf], 1),
            Err(DexVmError::BadRegister { pc: 0, register: 0 })
        );
        assert_eq!(run(4097, &[0xf], 1), Err(DexVmError::RegisterLimit));
    }
    #[test]
    fn unsupported_truncated_and_unreachable() {
        assert!(matches!(
            run(1, &[0x12, 0xf, 0xff], 10),
            Err(DexVmError::Unsupported { pc: 2, .. })
        ));
        assert_eq!(run(1, &[0x14, 1], 10), Err(DexVmError::Truncated { pc: 0 }));
        assert_eq!(run(1, &[0x12], 10), Err(DexVmError::FellOffEnd));
        assert_eq!(run(1, &[], 10), Err(DexVmError::EmptyCode));
        assert_eq!(
            run(1, &vec![0; MAX_CODE_UNITS + 1], 10),
            Err(DexVmError::CodeLimit)
        );
    }
    #[test]
    fn goto_checks_all_boundaries() {
        assert_eq!(
            run(1, &[0x29, 3, 0x13, 5, 0xf], 5),
            Err(DexVmError::BadBranch { pc: 0, target: 3 })
        );
        assert_eq!(
            run(1, &[0xff28], 1),
            Err(DexVmError::BadBranch { pc: 0, target: -1 })
        );
        assert_eq!(run(1, &[0x28], 1), Err(DexVmError::Malformed { pc: 0 }));
        assert_eq!(
            run(1, &[0x2a, 0, 0], 3),
            Err(DexVmError::BudgetExhausted { pc: 0 })
        );
        assert_eq!(
            run(1, &[0x0129, 0], 3),
            Err(DexVmError::Malformed { pc: 0 })
        );
        assert_eq!(run(1, &[0x0228, 0x0012, 0x5012, 0xf], 3), Ok(5));
    }
    #[test]
    fn conditional_loop_and_untaken_edges() {
        // v0=3; do {v0+=-1;} while(v0!=0); return v0
        let code = [0x3012, 0x00d8, 0xff00, 0x0039, 0xfffe, 0xf];
        assert_eq!(run(1, &code, 8), Ok(0));
        assert_eq!(run(1, &code, 7), Err(DexVmError::BudgetExhausted { pc: 5 }));
        assert_eq!(
            run(1, &[0x1012, 0x38, 1, 0xf], 5),
            Err(DexVmError::BadBranch { pc: 1, target: 2 })
        );
    }
    #[test]
    fn signed_nibble_and_lit8_sweep() {
        for raw in 0..16u16 {
            for byte in 0..256u16 {
                let signed = ((raw as i16) << 12) >> 12;
                let code = [(raw << 12) | 0x12, 0xd8, byte << 8, 0xf];
                assert_eq!(
                    run(1, &code, 3),
                    Ok(i32::from(signed) + i32::from(byte as i8))
                );
            }
        }
    }
}
