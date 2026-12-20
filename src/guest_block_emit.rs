//! Register-only A64 block lowering for the Windows x86-64 ABI.
//!
//! Output is a leaf function taking a mutable 31-element u64 register bank
//! in RCX. Only RAX and volatile arithmetic flags are clobbered. The fixed
//! final RET is the only control transfer. No guest address is dereferenced.
//! Budget/accounting, permissions, lifetimes and execution belong to the caller.

use crate::guest_decode::{Instruction, Width};
use std::fmt;

const MAX_OPS: usize = 256;
// Worst case: a 7-byte load, 6-byte arithmetic immediate, and a 7-byte store.
const MAX_BYTES_PER_OP: usize = 20;

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(crate) enum EmitError {
    Empty,
    TooLong,
    InvalidRegister,
    StackPointer,
    InvalidImmediate,
    Unsupported,
}

impl fmt::Display for EmitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "empty native register block",
            Self::TooLong => "native register block exceeds 256 instructions",
            Self::InvalidRegister => "register number is outside the A64 register field",
            Self::StackPointer => "SP/WSP is not supported by the native register block",
            Self::InvalidImmediate => "immediate is not representable by this A64 encoding",
            Self::Unsupported => "unsupported operation in native register block",
        })
    }
}

impl std::error::Error for EmitError {}

// Always address [rcx+disp32]. No guest-chosen pointer, scale or instruction
// byte: encodable offsets are exactly 0, 8, ..., 240.
fn slot(register: u8) -> Result<[u8; 4], EmitError> {
    match register {
        0..=30 => Ok((u32::from(register) * 8).to_le_bytes()),
        31 => Err(EmitError::StackPointer),
        _ => Err(EmitError::InvalidRegister),
    }
}

fn movz_ok(width: Width, value: u64) -> bool {
    let lanes = if width == Width::W32 { 2 } else { 4 };
    (0..lanes).any(|lane| value & !(0xffff_u64 << (lane * 16)) == 0)
}

fn arithmetic_imm(value: u64) -> Result<[u8; 4], EmitError> {
    if value <= 0xfff || (value & 0xfff == 0 && value >> 12 <= 0xfff) {
        // At most 0x00ff_f000; sign-extension of x86 imm32 is exact.
        Ok((value as u32).to_le_bytes())
    } else {
        Err(EmitError::InvalidImmediate)
    }
}

fn store_rax(code: &mut Vec<u8>, disp: [u8; 4]) {
    code.extend_from_slice(&[0x48, 0x89, 0x81]); // mov qword ptr [rcx+disp32],rax
    code.extend_from_slice(&disp);
}

/// On error, discards the entire block; a partially validated prefix is never returned.
pub(crate) fn emit(ops: &[Instruction]) -> Result<Vec<u8>, EmitError> {
    if ops.is_empty() {
        return Err(EmitError::Empty);
    }
    if ops.len() > MAX_OPS {
        return Err(EmitError::TooLong);
    }
    let mut code = Vec::with_capacity(ops.len() * MAX_BYTES_PER_OP + 1);
    for &op in ops {
        match op {
            Instruction::MovZ { width, rd, value } => {
                if rd > 31 {
                    return Err(EmitError::InvalidRegister);
                }
                if !movz_ok(width, value) {
                    return Err(EmitError::InvalidImmediate);
                }
                if rd == 31 {
                    continue; // MOVZ XZR/WZR consumes one guest op but writes nothing.
                }
                let dst = slot(rd)?;
                if width == Width::X64 {
                    code.extend_from_slice(&[0x48, 0xb8]); // movabs rax,imm64
                    code.extend_from_slice(&value.to_le_bytes());
                } else {
                    code.push(0xb8); // mov eax,imm32 zeroes the high half of RAX
                    code.extend_from_slice(&(value as u32).to_le_bytes());
                }
                store_rax(&mut code, dst);
            }
            Instruction::AddSubImm {
                width,
                rd,
                rn,
                imm,
                sub,
                set_flags: false,
            } => {
                let src = slot(rn)?;
                let dst = slot(rd)?;
                let imm = arithmetic_imm(imm)?;
                if width == Width::X64 {
                    code.push(0x48);
                }
                code.extend_from_slice(&[0x8b, 0x81]); // mov rax/eax,[rcx+disp32]
                code.extend_from_slice(&src);
                if width == Width::X64 {
                    code.push(0x48);
                }
                code.push(if sub { 0x2d } else { 0x05 }); // sub/add rax/eax,imm32
                code.extend_from_slice(&imm);
                // W arithmetic writes EAX, zeroing high 32; always store the full slot.
                store_rax(&mut code, dst);
            }
            _ => return Err(EmitError::Unsupported),
        }
    }
    code.push(0xc3);
    Ok(code)
}

fn flush_rax(code: &mut Vec<u8>, cached: &mut Option<(u8, bool)>) {
    if let Some((reg, true)) = cached.take() {
        store_rax(code, (u32::from(reg) * 8).to_le_bytes());
    } else {
        *cached = None;
    }
}

/// Faster straight-line lowering for cached blocks: keeps one active guest
/// register live in RAX across consecutive ops to avoid per-instruction
/// store-to-load forwarding stalls. Same Win64 ABI and validation as `emit`.
pub(crate) fn emit_fast(ops: &[Instruction]) -> Result<Vec<u8>, EmitError> {
    if ops.is_empty() {
        return Err(EmitError::Empty);
    }
    if ops.len() > MAX_OPS {
        return Err(EmitError::TooLong);
    }
    let mut code = Vec::with_capacity(ops.len() * 8 + 16);
    // (guest_reg, dirty). RAX always holds the full zero-extended 64-bit value.
    let mut cached: Option<(u8, bool)> = None;
    for &op in ops {
        match op {
            Instruction::MovZ { width, rd, value } => {
                if rd > 31 {
                    return Err(EmitError::InvalidRegister);
                }
                if !movz_ok(width, value) {
                    return Err(EmitError::InvalidImmediate);
                }
                if rd == 31 {
                    continue;
                }
                if cached.is_some_and(|(r, _)| r != rd) {
                    flush_rax(&mut code, &mut cached);
                }
                if value == 0 {
                    code.extend_from_slice(&[0x31, 0xc0]); // xor eax,eax
                } else if width == Width::X64 && value <= u32::MAX as u64 {
                    code.push(0xb8); // mov eax,imm32 (zero-extends to RAX)
                    code.extend_from_slice(&(value as u32).to_le_bytes());
                } else if width == Width::X64 {
                    code.extend_from_slice(&[0x48, 0xb8]); // movabs rax,imm64
                    code.extend_from_slice(&value.to_le_bytes());
                } else {
                    code.push(0xb8); // mov eax,imm32
                    code.extend_from_slice(&(value as u32).to_le_bytes());
                }
                cached = Some((rd, true));
            }
            Instruction::AddSubImm {
                width,
                rd,
                rn,
                imm,
                sub,
                set_flags: false,
            } => {
                let src = slot(rn)?;
                let _ = slot(rd)?;
                let imm_bytes = arithmetic_imm(imm)?;
                if cached.is_some_and(|(r, _)| r == rn) {
                    if rd != rn {
                        flush_rax(&mut code, &mut cached);
                    }
                } else {
                    flush_rax(&mut code, &mut cached);
                    if width == Width::X64 {
                        code.push(0x48);
                    }
                    code.extend_from_slice(&[0x8b, 0x81]); // mov rax/eax,[rcx+disp32]
                    code.extend_from_slice(&src);
                }
                if imm == 0 {
                    if width == Width::W32 {
                        code.extend_from_slice(&[0x89, 0xc0]); // mov eax,eax (zero upper 32)
                    }
                } else if imm <= 127 {
                    if width == Width::X64 {
                        code.push(0x48);
                    }
                    code.extend_from_slice(&[0x83, if sub { 0xe8 } else { 0xc0 }, imm as u8]);
                } else {
                    if width == Width::X64 {
                        code.push(0x48);
                    }
                    code.push(if sub { 0x2d } else { 0x05 });
                    code.extend_from_slice(&imm_bytes);
                }
                cached = Some((rd, true));
            }
            _ => return Err(EmitError::Unsupported),
        }
    }
    flush_rax(&mut code, &mut cached);
    code.push(0xc3);
    Ok(code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use Instruction::{AddSubImm, MovZ};
    use Width::{W32, X64};

    fn arith(width: Width, rd: u8, rn: u8, imm: u64, sub: bool) -> Instruction {
        AddSubImm {
            width,
            rd,
            rn,
            imm,
            sub,
            set_flags: false,
        }
    }

    #[test]
    fn encoding_x64_movz_last_slot_and_sub_max_imm_alias_safe() {
        let ops = [
            MovZ {
                width: X64,
                rd: 30,
                value: 0xffff_0000_0000_0000,
            },
            arith(X64, 30, 30, 0xfff000, true),
        ];
        let expected = [
            0x48, 0xb8, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0x48, 0x89, 0x81, 0xf0, 0, 0, 0, 0x48, 0x8b,
            0x81, 0xf0, 0, 0, 0, 0x48, 0x2d, 0, 0xf0, 0xff, 0, 0x48, 0x89, 0x81, 0xf0, 0, 0, 0,
            0xc3,
        ];
        assert_eq!(emit(&ops).unwrap(), expected);
    }

    #[test]
    fn encoding_w32_add_uses_eax_then_writes_entire_slot() {
        let ops = [
            MovZ {
                width: W32,
                rd: 0,
                value: 0xbeef0000,
            },
            arith(W32, 17, 0, 4095, false),
        ];
        let expected = [
            0xb8, 0, 0, 0xef, 0xbe, 0x48, 0x89, 0x81, 0, 0, 0, 0, 0x8b, 0x81, 0, 0, 0, 0, 0x05,
            0xff, 0x0f, 0, 0, 0x48, 0x89, 0x81, 0x88, 0, 0, 0, 0xc3,
        ];
        assert_eq!(emit(&ops).unwrap(), expected);
    }

    #[test]
    fn movz_zero_discard_and_block_length_are_checked() {
        let nop = MovZ {
            width: X64,
            rd: 31,
            value: 0,
        };
        assert_eq!(emit(&[]), Err(EmitError::Empty));
        assert_eq!(emit(&[nop; 256]).unwrap(), [0xc3]);
        assert_eq!(emit(&[nop; 257]), Err(EmitError::TooLong));
        assert_eq!(
            emit(&[arith(X64, 30, 0, 4095, false); 256]).unwrap().len(),
            20 * 256 + 1
        );
    }

    #[test]
    fn rejects_malformed_registers_immediates_and_nonregister_ops() {
        for op in [arith(W32, 31, 0, 0, false), arith(X64, 0, 31, 0, true)] {
            assert_eq!(emit(&[op]), Err(EmitError::StackPointer));
        }
        for op in [
            arith(W32, 32, 0, 0, false),
            arith(X64, 0, 255, 0, true),
            MovZ {
                width: X64,
                rd: 32,
                value: 0,
            },
        ] {
            assert_eq!(emit(&[op]), Err(EmitError::InvalidRegister));
        }
        for op in [
            arith(W32, 0, 1, 4097, false),
            arith(X64, 0, 1, 0x1000000, true),
            arith(X64, 0, 1, u64::MAX, false),
            MovZ {
                width: W32,
                rd: 31,
                value: 1_u64 << 32,
            },
            MovZ {
                width: X64,
                rd: 0,
                value: 0x10001,
            },
        ] {
            assert_eq!(emit(&[op]), Err(EmitError::InvalidImmediate));
        }
        for op in [
            AddSubImm {
                width: X64,
                rd: 0,
                rn: 1,
                imm: 10,
                sub: true,
                set_flags: true,
            },
            Instruction::LoadStoreUimm {
                width: X64,
                rt: 1,
                rn: 2,
                offset: 0,
                load: true,
            },
            Instruction::Cbnz {
                width: W32,
                rt: 0,
                offset: 4,
                nonzero: true,
            },
            Instruction::Ret { rn: 30 },
        ] {
            // Invalid suffix must invalidate the whole block, not truncate it.
            assert_eq!(
                emit(&[arith(X64, 1, 2, 0, false), op]),
                Err(EmitError::Unsupported)
            );
        }
    }
}
