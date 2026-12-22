//! Bounded structural decoder for an owned Dalvik instruction subset.
//! Produces immutable PC-indexed instructions; does not resolve DEX IDs,
//! type-check frames, enforce method signatures, or execute instructions.
//! The container reader must reject handler metadata before supplying insns[].
//! Opcode forms: https://source.android.com/docs/core/runtime/dalvik-bytecode

use std::fmt;

pub const MAX_CODE_UNITS: usize = 65_536;
pub const MAX_REGISTERS: u16 = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    EmptyCode,
    CodeLimit,
    RegisterLimit,
    Unsupported { pc: usize, opcode: u8 },
    Truncated { pc: usize },
    BadRegister { pc: usize, index: u16 },
    Malformed { pc: usize },
    MissingInvoke { pc: usize },
    BadBranch { pc: usize, target: i64 },
    BranchIntoResult { pc: usize, target: usize },
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DEX structural decode: {self:?}")
    }
}
impl std::error::Error for DecodeError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Register(u16);
impl Register {
    pub fn index(self) -> u16 {
        self.0
    }
}

/// Number in this DEX's own method_id table. This layer does not look it up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MethodId(pub u16);

/// A local string_id index, including const-string/jumbo's 32-bit form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StringId(pub u32);

/// A local type_id index. Its descriptor and construction policy are unresolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TypeId(pub u16);

/// A local field_id index. Ownership, kind and field type are unresolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldId(pub u16);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueKind {
    Scalar,
    Object,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Math {
    Add,
    Sub,
    Mul,
}

/// Signed narrow-integer relation, evaluated by the typed runner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compare {
    Lt,
    Ge,
    Gt,
    Le,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvokeKind {
    Virtual,
    Super,
    Direct,
    Static,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ArgLayout {
    Packed { regs: [Register; 5], count: u8 },
    Range { start: Register, count: u8 },
}

/// Checked argument *words* in call order. Wide values and signature matching
/// belong to the typed verifier, not to these register-word encodings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvokeArgs(ArgLayout);
impl InvokeArgs {
    pub fn len(self) -> usize {
        match self.0 {
            ArgLayout::Packed { count, .. } | ArgLayout::Range { count, .. } => usize::from(count),
        }
    }

    pub fn is_empty(self) -> bool {
        self.len() == 0
    }

    pub fn register(self, index: usize) -> Option<Register> {
        if index >= self.len() {
            return None;
        }
        match self.0 {
            ArgLayout::Packed { regs, .. } => regs.get(index).copied(),
            ArgLayout::Range { start, .. } => start.index().checked_add(index as u16).map(Register),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Nop,
    Const {
        dst: Register,
        value: i32,
    },
    ConstString {
        dst: Register,
        string: StringId,
    },
    CheckCast {
        value: Register,
        ty: TypeId,
    },
    NewInstance {
        dst: Register,
        ty: TypeId,
    },
    NewObjectArray {
        dst: Register,
        len: Register,
        ty: TypeId,
    },
    PutObjectArray {
        src: Register,
        array: Register,
        index: Register,
    },
    ConstClass {
        dst: Register,
        ty: TypeId,
    },
    GetField {
        kind: ValueKind,
        dst: Register,
        object: Register,
        field: FieldId,
    },
    GetStaticInt {
        dst: Register,
        field: FieldId,
    },
    PutField {
        kind: ValueKind,
        src: Register,
        object: Register,
        field: FieldId,
    },
    Move {
        kind: ValueKind,
        dst: Register,
        src: Register,
    },
    Math {
        kind: Math,
        dst: Register,
        left: Register,
        right: Register,
    },
    AddLiteral {
        dst: Register,
        src: Register,
        value: i32,
    },
    Goto {
        target: usize,
    },
    IfZero {
        reg: Register,
        equals: bool,
        target: usize,
    },
    IfEqual {
        left: Register,
        right: Register,
        equals: bool,
        target: usize,
    },
    IfCompare {
        kind: Compare,
        left: Register,
        /// None means a literal zero, never a register or null reference.
        right: Option<Register>,
        target: usize,
    },
    Invoke {
        kind: InvokeKind,
        method: MethodId,
        args: InvokeArgs,
    },
    MoveResult {
        kind: ValueKind,
        dst: Register,
    },
    Return {
        kind: ValueKind,
        src: Register,
    },
    ReturnVoid,
}

impl Op {
    fn target(self) -> Option<usize> {
        match self {
            Self::Goto { target }
            | Self::IfZero { target, .. }
            | Self::IfEqual { target, .. }
            | Self::IfCompare { target, .. } => Some(target),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Instruction {
    pub pc: usize,
    pub next_pc: usize,
    /// Retain the original opcode for adapters with smaller allowlists.
    pub opcode: u8,
    pub op: Op,
}

#[derive(Debug, PartialEq, Eq)]
pub struct DecodedMethod {
    registers: u16,
    code_units: usize,
    instructions: Vec<Instruction>,
}

impl DecodedMethod {
    pub fn registers(&self) -> u16 {
        self.registers
    }

    pub fn code_units(&self) -> usize {
        self.code_units
    }

    pub fn instructions(&self) -> &[Instruction] {
        &self.instructions
    }

    pub fn instruction_at(&self, pc: usize) -> Option<&Instruction> {
        self.instructions
            .binary_search_by_key(&pc, |insn| insn.pc)
            .ok()
            .map(|i| &self.instructions[i])
    }
}

fn math(offset: u8) -> Math {
    match offset {
        0 => Math::Add,
        1 => Math::Sub,
        _ => Math::Mul,
    }
}

/// Decode every code unit, including unreachable instructions. Checked
/// boundaries prevent branches into operands and result consumers. Whether
/// a method can fall off its end, and whether an invoke has a result of
/// the consumed kind, are separate control-flow/type-verifier checks.
pub fn decode(registers: u16, code: &[u16]) -> Result<DecodedMethod, DecodeError> {
    decode_with_profile(registers, code, DecodeProfile::Structural)
}

/// Decode only the legacy no-argument integer VM's opcode subset, using its
/// validation order when malformed legacy inputs have more than one error.
/// The modern decoder does not inherit this compatibility policy.
pub(crate) fn decode_legacy_integer(
    registers: u16,
    code: &[u16],
) -> Result<DecodedMethod, DecodeError> {
    decode_with_profile(registers, code, DecodeProfile::LegacyInteger)
}

pub(crate) fn decode_portable(registers: u16, code: &[u16]) -> Result<DecodedMethod, DecodeError> {
    decode_with_profile(registers, code, DecodeProfile::Portable)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DecodeProfile {
    Structural,
    Portable,
    LegacyInteger,
}

impl DecodeProfile {
    fn permits(self, opcode: u8) -> bool {
        self != Self::LegacyInteger
            || matches!(
                opcode,
                0x00 | 0x01 | 0x0f | 0x12..=0x14 | 0x28..=0x2a | 0x38 | 0x39 | 0x90..=0x92 | 0xd8
            )
    }
}

fn decode_with_profile(
    registers: u16,
    code: &[u16],
    profile: DecodeProfile,
) -> Result<DecodedMethod, DecodeError> {
    if code.is_empty() {
        return Err(DecodeError::EmptyCode);
    }
    if code.len() > MAX_CODE_UNITS {
        return Err(DecodeError::CodeLimit);
    }
    if registers > MAX_REGISTERS {
        return Err(DecodeError::RegisterLimit);
    }
    let mut decoded = DecodedMethod {
        registers,
        code_units: code.len(),
        instructions: Vec::new(),
    };
    let mut pc = 0;
    while let Some(&word) = code.get(pc) {
        let opcode = word as u8;
        // A disallowed legacy opcode is rejected at its own PC without
        // attempting to parse any operands under the broader profile.
        if !profile.permits(opcode) {
            return Err(DecodeError::Unsupported { pc, opcode });
        }
        let a = (word >> 8) as u8;
        let low = u16::from(a & 15);
        let high = u16::from(a >> 4);
        let malformed = DecodeError::Malformed { pc };
        let read = |offset| {
            code.get(pc + offset)
                .copied()
                .ok_or(DecodeError::Truncated { pc })
        };
        let reg = |index| {
            if index < registers {
                Ok(Register(index))
            } else {
                Err(DecodeError::BadRegister { pc, index })
            }
        };
        let target = |delta: i32| {
            let dest = pc as i64 + i64::from(delta);
            if dest < 0 || dest >= code.len() as i64 {
                Err(DecodeError::BadBranch { pc, target: dest })
            } else {
                Ok(dest as usize)
            }
        };
        let (op, width) = match opcode {
            0x00 if a == 0 => (Op::Nop, 1),
            0x01..=0x03 | 0x07..=0x09 => {
                let (kind, form) = if opcode < 0x07 {
                    (ValueKind::Scalar, opcode - 1)
                } else {
                    (ValueKind::Object, opcode - 7)
                };
                let (dst, src, width) = match form {
                    0 => (low, high, 1),
                    1 => (u16::from(a), read(1)?, 2),
                    _ if a == 0 => (read(1)?, read(2)?, 3),
                    _ => return Err(malformed),
                };
                (
                    Op::Move {
                        kind,
                        dst: reg(dst)?,
                        src: reg(src)?,
                    },
                    width,
                )
            }
            0x0a | 0x0c => {
                if !decoded
                    .instructions
                    .last()
                    .is_some_and(|last| matches!(last.op, Op::Invoke { .. }))
                {
                    return Err(DecodeError::MissingInvoke { pc });
                }
                let kind = if opcode == 0x0a {
                    ValueKind::Scalar
                } else {
                    ValueKind::Object
                };
                (
                    Op::MoveResult {
                        kind,
                        dst: reg(u16::from(a))?,
                    },
                    1,
                )
            }
            0x0e => {
                if a != 0 {
                    return Err(malformed);
                }
                (Op::ReturnVoid, 1)
            }
            0x0f | 0x11 => {
                let kind = if opcode == 0x0f {
                    ValueKind::Scalar
                } else {
                    ValueKind::Object
                };
                (
                    Op::Return {
                        kind,
                        src: reg(u16::from(a))?,
                    },
                    1,
                )
            }
            0x12..=0x15 => {
                if profile == DecodeProfile::LegacyInteger && matches!(opcode, 0x13 | 0x14) {
                    // The historical integer VM validated this destination
                    // first, even when the following literal was truncated.
                    reg(u16::from(a))?;
                }
                let (dst, value, width) = match opcode {
                    0x12 => (low, i32::from((word as i16) >> 12), 1),
                    0x13 => (u16::from(a), i32::from(read(1)? as i16), 2),
                    0x14 => (
                        u16::from(a),
                        (u32::from(read(1)?) | (u32::from(read(2)?) << 16)) as i32,
                        3,
                    ),
                    _ => (u16::from(a), i32::from(read(1)?) << 16, 2),
                };
                (
                    Op::Const {
                        dst: reg(dst)?,
                        value,
                    },
                    width,
                )
            }
            0x1a | 0x1b => {
                let low = u32::from(read(1)?);
                let (index, width) = if opcode == 0x1a {
                    (low, 2)
                } else {
                    (low | (u32::from(read(2)?) << 16), 3)
                };
                (
                    Op::ConstString {
                        dst: reg(u16::from(a))?,
                        string: StringId(index),
                    },
                    width,
                )
            }
            0x1c if profile == DecodeProfile::Portable => (
                Op::ConstClass {
                    dst: reg(u16::from(a))?,
                    ty: TypeId(read(1)?),
                },
                2,
            ),
            0x1f if profile == DecodeProfile::Portable => (
                Op::CheckCast { value: reg(u16::from(a))?, ty: TypeId(read(1)?) },
                2,
            ),
            0x22 => {
                let ty = TypeId(read(1)?);
                (
                    Op::NewInstance {
                        dst: reg(u16::from(a))?,
                        ty,
                    },
                    2,
                )
            }
            0x23 if profile == DecodeProfile::Portable => (
                Op::NewObjectArray {
                    dst: reg(low)?,
                    len: reg(high)?,
                    ty: TypeId(read(1)?),
                },
                2,
            ),
            0x4d if profile == DecodeProfile::Portable => {
                let bc = read(1)?;
                (
                    Op::PutObjectArray {
                        src: reg(u16::from(a))?,
                        array: reg(bc & 255)?,
                        index: reg(bc >> 8)?,
                    },
                    2,
                )
            }
            0x28..=0x2a => {
                if opcode != 0x28 && a != 0 {
                    return Err(malformed);
                }
                let (delta, width) = match opcode {
                    0x28 => (i32::from(a as i8), 1),
                    0x29 => (i32::from(read(1)? as i16), 2),
                    _ => (
                        (u32::from(read(1)?) | (u32::from(read(2)?) << 16)) as i32,
                        3,
                    ),
                };
                if delta == 0 && opcode != 0x2a {
                    return Err(malformed);
                }
                (
                    Op::Goto {
                        target: target(delta)?,
                    },
                    width,
                )
            }
            0x32 | 0x33 | 0x38 | 0x39 => {
                let delta = i32::from(read(1)? as i16);
                if delta == 0 {
                    return Err(malformed);
                }
                if profile == DecodeProfile::LegacyInteger {
                    // Legacy admits only the zero-comparison forms in this
                    // arm: its register check preceded target arithmetic.
                    reg(u16::from(a))?;
                }
                let target = target(delta)?;
                let op = if opcode <= 0x33 {
                    Op::IfEqual {
                        left: reg(low)?,
                        right: reg(high)?,
                        equals: opcode == 0x32,
                        target,
                    }
                } else {
                    Op::IfZero {
                        reg: reg(u16::from(a))?,
                        equals: opcode == 0x38,
                        target,
                    }
                };
                (op, 2)
            }
            0x34..=0x37 | 0x3a..=0x3d => {
                let delta = i32::from(read(1)? as i16);
                if delta == 0 {
                    return Err(malformed);
                }
                let target = target(delta)?;
                let kind = match opcode {
                    0x34 | 0x3a => Compare::Lt,
                    0x35 | 0x3b => Compare::Ge,
                    0x36 | 0x3c => Compare::Gt,
                    _ => Compare::Le,
                };
                let (left, right) = if opcode <= 0x37 {
                    (reg(low)?, Some(reg(high)?))
                } else {
                    (reg(u16::from(a))?, None)
                };
                (
                    Op::IfCompare {
                        kind,
                        left,
                        right,
                        target,
                    },
                    2,
                )
            }
            0x60 if profile == DecodeProfile::Portable => (
                Op::GetStaticInt {
                    dst: reg(u16::from(a))?,
                    field: FieldId(read(1)?),
                },
                2,
            ),
            0x52 | 0x54 | 0x59 | 0x5b => {
                let field = FieldId(read(1)?);
                let value = reg(low)?;
                let object = reg(high)?;
                let kind = if matches!(opcode, 0x54 | 0x5b) {
                    ValueKind::Object
                } else {
                    ValueKind::Scalar
                };
                let op = if matches!(opcode, 0x52 | 0x54) {
                    Op::GetField {
                        kind,
                        dst: value,
                        object,
                        field,
                    }
                } else {
                    Op::PutField {
                        kind,
                        src: value,
                        object,
                        field,
                    }
                };
                (op, 2)
            }
            0x6e..=0x71 | 0x74..=0x77 => {
                let method = MethodId(read(1)?);
                let word2 = read(2)?;
                let range = opcode >= 0x74;
                let kind = match if range { opcode - 6 } else { opcode } {
                    0x6e => InvokeKind::Virtual,
                    0x6f => InvokeKind::Super,
                    0x70 => InvokeKind::Direct,
                    _ => InvokeKind::Static,
                };
                let args = if range {
                    if a == 0 {
                        if word2 != 0 {
                            return Err(malformed);
                        }
                    } else {
                        let last = word2.checked_add(u16::from(a) - 1).ok_or(malformed)?;
                        reg(last)?;
                    }
                    InvokeArgs(ArgLayout::Range {
                        start: Register(word2),
                        count: a,
                    })
                } else {
                    let count = high as u8;
                    let mut regs = [Register(0); 5];
                    if usize::from(count) > regs.len() {
                        return Err(malformed);
                    }
                    let nibbles = [
                        word2 & 15,
                        (word2 >> 4) & 15,
                        (word2 >> 8) & 15,
                        word2 >> 12,
                        low,
                    ];
                    for (index, n) in nibbles.into_iter().enumerate() {
                        if index < usize::from(count) {
                            regs[index] = reg(n)?;
                        } else if n != 0 {
                            return Err(malformed);
                        }
                    }
                    InvokeArgs(ArgLayout::Packed { regs, count })
                };
                (Op::Invoke { kind, method, args }, 3)
            }
            0x90..=0x92 => {
                let bc = read(1)?;
                (
                    Op::Math {
                        kind: math(opcode - 0x90),
                        dst: reg(u16::from(a))?,
                        left: reg(bc & 255)?,
                        right: reg(bc >> 8)?,
                    },
                    2,
                )
            }
            0xb0..=0xb2 => {
                let dst = reg(low)?;
                (
                    Op::Math {
                        kind: math(opcode - 0xb0),
                        dst,
                        left: dst,
                        right: reg(high)?,
                    },
                    1,
                )
            }
            0xd0 => (
                Op::AddLiteral {
                    dst: reg(low)?,
                    src: reg(high)?,
                    value: i32::from(read(1)? as i16),
                },
                2,
            ),
            0xd8 => {
                let bc = read(1)?;
                (
                    Op::AddLiteral {
                        dst: reg(u16::from(a))?,
                        src: reg(bc & 255)?,
                        value: i32::from((bc >> 8) as i8),
                    },
                    2,
                )
            }
            _ => return Err(DecodeError::Unsupported { pc, opcode }),
        };
        decoded.instructions.push(Instruction {
            pc,
            next_pc: pc + width,
            opcode,
            op,
        });
        pc += width;
    }
    for insn in &decoded.instructions {
        let Some(target) = insn.op.target() else {
            continue;
        };
        let dest = decoded
            .instruction_at(target)
            .ok_or(DecodeError::BadBranch {
                pc: insn.pc,
                target: target as i64,
            })?;
        if matches!(dest.op, Op::MoveResult { .. }) {
            return Err(DecodeError::BranchIntoResult {
                pc: insn.pc,
                target,
            });
        }
    }
    Ok(decoded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{apk, dex};

    #[test]
    fn only_portable_profile_decodes_exact_checked_cast_operands() {
        let words = [0x031f, 0x0015, 0x000e];
        let cast = decode_portable(4, &words).unwrap().instruction_at(0).unwrap().op;
        assert_eq!(cast, Op::CheckCast { value: Register(3), ty: TypeId(21) });
        assert_eq!(decode(4, &words), Err(DecodeError::Unsupported { pc: 0, opcode: 0x1f }));
        assert_eq!(decode_portable(3, &words), Err(DecodeError::BadRegister { pc: 0, index: 3 }));
    }

    #[test]
    fn only_portable_profile_decodes_exact_bounded_object_array_operations() {
        let words = [0x2223, 19, 0x014d, 0x0402, 0x000e];
        assert_eq!(decode(5, &words), Err(DecodeError::Unsupported { pc: 0, opcode: 0x23 }));
        let ops = decode_portable(5, &words).unwrap();
        assert_eq!(ops.instruction_at(0).unwrap().op,
            Op::NewObjectArray { dst: Register(2), len: Register(2), ty: TypeId(19) });
        assert_eq!(ops.instruction_at(2).unwrap().op,
            Op::PutObjectArray { src: Register(1), array: Register(2), index: Register(4) });
        assert_eq!(decode_portable(4, &words), Err(DecodeError::BadRegister { pc: 2, index: 4 }));
        assert_eq!(decode_portable(5, &[0x2223]), Err(DecodeError::Truncated { pc: 0 }));
        assert_eq!(decode_portable(5, &[0x014d]), Err(DecodeError::Truncated { pc: 0 }));
        assert_eq!(decode_portable(5, &[0x0024, 19, 0, 0x000e]),
            Err(DecodeError::Unsupported { pc: 0, opcode: 0x24 }));
    }

    #[test]
    fn actual_d8_caller_and_secondary_method_produce_typed_local_ops() {
        let package = include_bytes!("../fixtures/cross-dex/cross-42.apk");
        let caller = apk::read_dex_member(package, 1).unwrap();
        let callee = apk::read_dex_member(package, 2).unwrap();
        let entry =
            dex::find_static_i32_method(&caller, "Lcom/example/cross/Entry;", "answer").unwrap();
        let helper =
            dex::find_static_i32_method(&callee, "Lcom/example/cross/Helper;", "value").unwrap();
        let program = decode(entry.registers, &entry.code).unwrap();
        assert_eq!(program.registers(), entry.registers);
        assert_eq!(program.code_units(), 5);
        let Op::Invoke {
            kind: InvokeKind::Static,
            method,
            args,
        } = program.instruction_at(0).unwrap().op
        else {
            panic!("D8 entry does not invoke the secondary DEX");
        };
        assert!(args.is_empty());
        assert_eq!(method, MethodId(entry.code[1]));
        assert_eq!(
            dex::read_static_i32_reference(&caller, method.0)
                .unwrap()
                .name,
            "value"
        );
        assert!(program.instruction_at(1).is_none());
        assert_eq!(
            program.instruction_at(3).unwrap().op,
            Op::MoveResult {
                kind: ValueKind::Scalar,
                dst: Register(0)
            }
        );
        assert_eq!(
            program.instruction_at(4).unwrap().op,
            Op::Return {
                kind: ValueKind::Scalar,
                src: Register(0)
            }
        );
        let helper = decode(helper.registers, &helper.code).unwrap();
        assert_eq!(
            helper.instructions()[0].op,
            Op::Const {
                dst: Register(0),
                value: 42
            }
        );

        let standard =
            apk::read_classes_dex(include_bytes!("../fixtures/standard/standard-smoke.apk"))
                .unwrap();
        let control =
            dex::find_static_i32_method(&standard, "Lcom/example/standard/Smoke;", "control")
                .unwrap();
        assert_eq!(
            decode(control.registers, &control.code)
                .unwrap()
                .instructions()[0]
                .op,
            Op::Const {
                dst: Register(0),
                value: -17
            }
        );
    }

    #[test]
    fn normalizes_signed_scalars_and_keeps_form_for_policy_adapters() {
        let code = [0xf012, 0x0115, 0xffff, 0x10b0, 0x01d8, 0x8000, 0x000f];
        let program = decode(2, &code).unwrap();
        assert_eq!(
            program.instruction_at(0).unwrap().op,
            Op::Const {
                dst: Register(0),
                value: -1
            }
        );
        assert_eq!(
            program.instruction_at(1).unwrap().op,
            Op::Const {
                dst: Register(1),
                value: -65536
            }
        );
        assert_eq!(
            *program.instruction_at(3).unwrap(),
            Instruction {
                pc: 3,
                next_pc: 4,
                opcode: 0xb0,
                op: Op::Math {
                    kind: Math::Add,
                    dst: Register(0),
                    left: Register(0),
                    right: Register(1)
                }
            }
        );
        assert_eq!(
            program.instruction_at(4).unwrap().op,
            Op::AddLiteral {
                dst: Register(1),
                src: Register(0),
                value: -128
            }
        );
        let back_edge = decode(1, &[0x0012, 0x0038, 0xffff, 0x000f]).unwrap();
        assert!(matches!(
            back_edge.instructions()[1].op,
            Op::IfZero { target: 0, .. }
        ));
    }

    #[test]
    fn decodes_canonical_packed_and_range_invoke_word_registers() {
        let packed = decode(4, &[0x3070, 7, 0x0310, 0x020c, 0x0211]).unwrap();
        let Op::Invoke {
            kind: InvokeKind::Direct,
            args,
            ..
        } = packed.instructions()[0].op
        else {
            panic!("expected direct invoke");
        };
        assert_eq!(
            (
                args.register(0),
                args.register(1),
                args.register(2),
                args.register(3)
            ),
            (
                Some(Register(0)),
                Some(Register(1)),
                Some(Register(3)),
                None
            )
        );
        assert_eq!(
            packed.instructions()[1].op,
            Op::MoveResult {
                kind: ValueKind::Object,
                dst: Register(2)
            }
        );

        let range = decode(302, &[0x0277, 19, 300, 0x000e]).unwrap();
        let Op::Invoke {
            kind: InvokeKind::Static,
            args,
            ..
        } = range.instructions()[0].op
        else {
            panic!("expected static range invoke");
        };
        assert_eq!(args.len(), 2);
        assert_eq!(args.register(1).map(Register::index), Some(301));
        assert_eq!(args.register(usize::MAX), None);
    }

    #[test]
    fn standard_signed_click_dex_decodes_owned_object_forms() {
        let apk_bytes = include_bytes!("../fixtures/signed_click/signed-click.apk");
        let dex_bytes = apk::read_classes_dex(apk_bytes).unwrap();
        let click =
            dex::find_click_references(&dex_bytes, "Lcom/example/clickfixture/MainActivity;")
                .unwrap();
        let start = decode(
            click.activity.on_create.registers,
            &click.activity.on_create.code,
        )
        .unwrap();
        let click_body = decode(click.on_click.registers, &click.on_click.code).unwrap();
        assert_eq!(
            *start.instruction_at(3).unwrap(),
            Instruction {
                pc: 3,
                next_pc: 5,
                opcode: 0x22,
                op: Op::NewInstance {
                    dst: Register(2),
                    ty: TypeId(click.button_type)
                },
            }
        );
        assert_eq!(
            start.instruction_at(8).unwrap().op,
            Op::PutField {
                kind: ValueKind::Object,
                src: Register(2),
                object: Register(1),
                field: FieldId(click.button_field),
            }
        );
        assert_eq!(
            start.instruction_at(10).unwrap().op,
            Op::ConstString {
                dst: Register(0),
                string: StringId(u32::from(click.zero_string))
            }
        );
        assert_eq!(
            click_body.instruction_at(0).unwrap().op,
            Op::GetField {
                kind: ValueKind::Object,
                dst: Register(0),
                object: Register(1),
                field: FieldId(click.button_field),
            }
        );
        assert_eq!(
            click_body.instruction_at(5).unwrap().op,
            Op::GetField {
                kind: ValueKind::Scalar,
                dst: Register(2),
                object: Register(1),
                field: FieldId(click.count_field),
            }
        );
        assert_eq!(
            click_body.instruction_at(9).unwrap().op,
            Op::PutField {
                kind: ValueKind::Scalar,
                src: Register(2),
                object: Register(1),
                field: FieldId(click.count_field),
            }
        );
    }

    #[test]
    fn object_forms_check_operand_widths_and_keep_jumbo_string_index() {
        let jumbo = decode(251, &[0xfa1b, 0x7654, 0xfedc, 0x000e]).unwrap();
        assert_eq!(
            jumbo.instructions()[0],
            Instruction {
                pc: 0,
                next_pc: 3,
                opcode: 0x1b,
                op: Op::ConstString {
                    dst: Register(250),
                    string: StringId(0xfedc_7654)
                }
            }
        );
        assert_eq!(
            decode(1, &[0x001b, 0x4321]),
            Err(DecodeError::Truncated { pc: 0 })
        );
        assert_eq!(
            decode(250, &[0xfa22, 0xffff]),
            Err(DecodeError::BadRegister { pc: 0, index: 250 })
        );
        assert_eq!(
            decode(15, &[0xf054, 0x1234]),
            Err(DecodeError::BadRegister { pc: 0, index: 15 })
        );
        let field = decode(16, &[0xff59, 0xffff, 0x000e]).unwrap();
        assert_eq!(
            field.instructions()[0].op,
            Op::PutField {
                kind: ValueKind::Scalar,
                src: Register(15),
                object: Register(15),
                field: FieldId(0xffff)
            }
        );
        for opcode in [0x53, 0x55, 0x5a, 0x62] {
            assert_eq!(
                decode(1, &[u16::from(opcode)]),
                Err(DecodeError::Unsupported { pc: 0, opcode })
            );
        }
        for opcode in [0x1a, 0x1b, 0x22, 0x52, 0x54, 0x59, 0x5b] {
            assert_eq!(
                decode_legacy_integer(1, &[u16::from(opcode)]),
                Err(DecodeError::Unsupported { pc: 0, opcode })
            );
        }
    }

    #[test]
    fn portable_explicit_intent_const_class_is_portable_only() {
        let code = [0x011c, 0x1234, 0x000e];
        let decoded = decode_portable(2, &code).unwrap();
        assert_eq!(
            decoded.instructions()[0].op,
            Op::ConstClass { dst: Register(1), ty: TypeId(0x1234) }
        );
        assert_eq!(decoded.instructions()[0].next_pc, 2);
        assert_eq!(decode(2, &code), Err(DecodeError::Unsupported { pc: 0, opcode: 0x1c }));
        assert_eq!(
            decode_legacy_integer(2, &code),
            Err(DecodeError::Unsupported { pc: 0, opcode: 0x1c })
        );
    }

    #[test]
    fn ordered_conditionals_normalize_two_registers_and_literal_zero() {
        for (i, kind) in [Compare::Lt, Compare::Ge, Compare::Gt, Compare::Le]
            .into_iter()
            .enumerate()
        {
            for (word, right) in [
                (0x2134 + i as u16, Some(Register(2))),
                (0x013a + i as u16, None),
            ] {
                let program = decode(3, &[word, 2, 0x000e]).unwrap();
                assert_eq!(
                    program.instructions()[0],
                    Instruction {
                        pc: 0,
                        next_pc: 2,
                        opcode: word as u8,
                        op: Op::IfCompare {
                            kind,
                            left: Register(1),
                            right,
                            target: 2
                        },
                    }
                );
            }
        }
        let signed_back_edge = decode(1, &[0x0012, 0x003d, 0xffff, 0x000e]).unwrap();
        assert_eq!(
            signed_back_edge.instructions()[1].op,
            Op::IfCompare {
                kind: Compare::Le,
                left: Register(0),
                right: None,
                target: 0
            }
        );
    }

    #[test]
    fn ordered_conditionals_check_registers_offsets_and_target_boundaries() {
        assert_eq!(
            decode(2, &[0x2034, 2, 0x000e]),
            Err(DecodeError::BadRegister { pc: 0, index: 2 })
        );
        assert_eq!(
            decode(2, &[0x023a, 2, 0x000e]),
            Err(DecodeError::BadRegister { pc: 0, index: 2 })
        );
        assert_eq!(decode(1, &[0x0037]), Err(DecodeError::Truncated { pc: 0 }));
        assert_eq!(
            decode(1, &[0x003a, 0, 0x000e]),
            Err(DecodeError::Malformed { pc: 0 })
        );
        assert_eq!(
            decode(2, &[0x1034, 3, 0x0013, 42, 0x000e]),
            Err(DecodeError::BadBranch { pc: 0, target: 3 })
        );
        assert_eq!(
            decode(1, &[0x003a, 5, 0x0071, 9, 0, 0x000a, 0x000f]),
            Err(DecodeError::BranchIntoResult { pc: 0, target: 5 })
        );
    }

    #[test]
    fn legacy_rejects_outside_subset_before_decoding_modern_operands() {
        for opcode in [
            0x02, 0x03, 0x07, 0x0a, 0x0c, 0x0e, 0x11, 0x15, 0x32, 0x34, 0x3a, 0x6e, 0x71, 0x77,
            0xb0, 0xd0,
        ] {
            assert_eq!(
                decode_legacy_integer(1, &[0x0012, u16::from(opcode)]),
                Err(DecodeError::Unsupported { pc: 1, opcode })
            );
        }
        assert_eq!(
            decode_legacy_integer(1, &[0x0228, 0x0013, 1, 0x0015]),
            Err(DecodeError::Unsupported {
                pc: 3,
                opcode: 0x15
            }),
            "legacy scans all instructions before checking branch boundaries"
        );
        assert_eq!(
            decode(1, &[0x0012, 0x0015]),
            Err(DecodeError::Truncated { pc: 1 }),
            "the same modern opcode must instead try to read its literal"
        );
    }

    #[test]
    fn legacy_const_and_ifz_keep_their_historical_first_errors() {
        for code in [[0x0113, 0x0000], [0x0114, 0xabcd]] {
            // const/16 has no literal if supplied as a single word.
            let code = if code[0] as u8 == 0x13 {
                &code[..1]
            } else {
                &code[..]
            };
            assert_eq!(
                decode_legacy_integer(1, code),
                Err(DecodeError::BadRegister { pc: 0, index: 1 })
            );
            assert_eq!(decode(1, code), Err(DecodeError::Truncated { pc: 0 }));
        }
        for branch in [0x0138, 0x0139] {
            assert_eq!(
                decode_legacy_integer(1, &[branch, 0xffff]),
                Err(DecodeError::BadRegister { pc: 0, index: 1 })
            );
            assert_eq!(
                decode(1, &[branch, 0xffff]),
                Err(DecodeError::BadBranch { pc: 0, target: -1 })
            );
            assert_eq!(
                decode_legacy_integer(1, &[branch, 0]),
                Err(DecodeError::Malformed { pc: 0 })
            );
            assert_eq!(
                decode_legacy_integer(1, &[branch]),
                Err(DecodeError::Truncated { pc: 0 })
            );
        }
    }

    #[test]
    fn legacy_keeps_canonical_padding_and_zero_displacement_rules() {
        for code in [
            &[0x0129][..],
            &[0x012a][..],
            &[0x0028][..],
            &[0x0029, 0][..],
        ] {
            assert_eq!(
                decode_legacy_integer(0, code),
                Err(DecodeError::Malformed { pc: 0 })
            );
        }
        assert_eq!(
            decode_legacy_integer(0, &[0x0100]),
            Err(DecodeError::Unsupported { pc: 0, opcode: 0 })
        );
        let self_goto = decode_legacy_integer(0, &[0x002a, 0, 0]).unwrap();
        assert_eq!(self_goto.instructions()[0].op, Op::Goto { target: 0 });
        assert_eq!(
            decode_legacy_integer(0, &[0x0090]),
            Err(DecodeError::Truncated { pc: 0 }),
            "math operands still precede the destination check"
        );
    }

    #[test]
    fn rejects_structural_errors_before_any_execution() {
        assert_eq!(decode(0, &[]), Err(DecodeError::EmptyCode));
        assert_eq!(
            decode(MAX_REGISTERS + 1, &[0x000e]),
            Err(DecodeError::RegisterLimit)
        );
        assert_eq!(
            decode(1, &vec![0; MAX_CODE_UNITS + 1]),
            Err(DecodeError::CodeLimit)
        );
        assert_eq!(
            decode(1, &[0x0071, 1]),
            Err(DecodeError::Truncated { pc: 0 })
        );
        assert_eq!(
            decode(1, &[0x000a, 0x000f]),
            Err(DecodeError::MissingInvoke { pc: 0 })
        );
        assert_eq!(
            decode(1, &[0x0428, 0x0071, 9, 0, 0x000a, 0x000f]),
            Err(DecodeError::BranchIntoResult { pc: 0, target: 4 })
        );
        assert_eq!(
            decode(1, &[0x0228, 0x0013, 42, 0x000f]),
            Err(DecodeError::BadBranch { pc: 0, target: 2 })
        );
        assert_eq!(
            decode(1, &[0xff28]),
            Err(DecodeError::BadBranch { pc: 0, target: -1 })
        );
        assert_eq!(
            decode(1, &[0x0071, 1, 1]),
            Err(DecodeError::Malformed { pc: 0 })
        );
        assert_eq!(
            decode(302, &[0x0377, 1, 300]),
            Err(DecodeError::BadRegister { pc: 0, index: 302 })
        );
        assert_eq!(
            decode(1, &[0x0277, 1, u16::MAX]),
            Err(DecodeError::Malformed { pc: 0 })
        );
        assert_eq!(
            decode(1, &[0x000d]),
            Err(DecodeError::Unsupported {
                pc: 0,
                opcode: 0x0d
            })
        );
        assert_eq!(
            decode(1, &[0x0023]),
            Err(DecodeError::Unsupported {
                pc: 0,
                opcode: 0x23
            })
        );
    }
}
