//! Bounded scalar execution across the canonical DEX members of one APK.
//! Only ordinary public static ()I methods from the linked DEX declaration
//! parser are eligible. This is not ART: no class initialization, objects,
//! exceptions, branches, native calls, framework, or host effects.

use crate::classpath::{ClassPathError, DexSet};
use crate::dex::{DexError, DexMethod, find_linked_static_i32_method, read_static_i32_reference};
use crate::dex_vm::{MAX_REGISTERS, MAX_STEPS};
use std::collections::HashMap;
use std::fmt;

const MAX_DEPTH: usize = 32;
const MAX_METHODS: usize = 64;
const MAX_METHOD_UNITS: usize = 4096;
const MAX_TOTAL_UNITS: usize = 65536;
const MAX_LINKS: usize = 4096;

#[derive(Debug, PartialEq, Eq)]
pub enum LinkedDexError {
    ClassPath(ClassPathError),
    Dex {
        ordinal: u32,
        error: DexError,
    },
    Unsupported {
        ordinal: u32,
        pc: usize,
        opcode: u8,
    },
    BadCode {
        ordinal: u32,
        pc: usize,
        reason: &'static str,
    },
    BadRegister {
        ordinal: u32,
        pc: usize,
        register: u8,
    },
    Uninitialized {
        ordinal: u32,
        pc: usize,
        register: u8,
    },
    BudgetExhausted {
        ordinal: u32,
        pc: usize,
    },
    Limit(&'static str),
}
impl fmt::Display for LinkedDexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "linked DEX: {self:?}")
    }
}
impl std::error::Error for LinkedDexError {}
type R<T> = Result<T, LinkedDexError>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Math {
    Add,
    Sub,
    Mul,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    Nop,
    Load(u8, i32),
    Move(u8, u8),
    Calculate(Math, u8, u8, u8),
    AddLiteral(u8, u8, i32),
    Invoke(u16),
    MoveResult(u8),
    Return(u8),
}
type Program = Vec<(usize, Op)>;

fn validate(ordinal: u32, registers: u16, code: &[u16]) -> R<Program> {
    let bad = |pc, reason| LinkedDexError::BadCode {
        ordinal,
        pc,
        reason,
    };
    if registers == 0 || registers > MAX_REGISTERS {
        return Err(LinkedDexError::Limit("register count"));
    }
    if code.is_empty() || code.len() > MAX_METHOD_UNITS {
        return Err(LinkedDexError::Limit("method code units"));
    }
    let mut result = Vec::new();
    let mut pc = 0;
    let mut prior_invoke = false;
    while pc < code.len() {
        let w = code[pc];
        let a = (w >> 8) as u8;
        let opcode = w as u8;
        let read = |n| {
            code.get(pc + n)
                .copied()
                .ok_or(bad(pc, "truncated instruction"))
        };
        let reg = |r| {
            if u16::from(r) >= registers {
                Err(LinkedDexError::BadRegister {
                    ordinal,
                    pc,
                    register: r,
                })
            } else {
                Ok(r)
            }
        };
        let math = |kind| match kind {
            0 => Math::Add,
            1 => Math::Sub,
            _ => Math::Mul,
        };
        let (op, width) = match opcode {
            0x00 if a == 0 => (Op::Nop, 1),
            0x01 => (Op::Move(reg(a & 15)?, reg(a >> 4)?), 1),
            0x0a if prior_invoke => (Op::MoveResult(reg(a)?), 1),
            0x0a => return Err(bad(pc, "move-result must immediately follow invoke-static")),
            0x0f if pc + 1 == code.len() => (Op::Return(reg(a)?), 1),
            0x0f => return Err(bad(pc, "straight-line return must be last")),
            0x12 => (Op::Load(reg(a & 15)?, i32::from((w as i16) >> 12)), 1),
            0x13 => (Op::Load(reg(a)?, i32::from(read(1)? as i16)), 2),
            0x14 => (
                Op::Load(
                    reg(a)?,
                    (u32::from(read(1)?) | (u32::from(read(2)?) << 16)) as i32,
                ),
                3,
            ),
            0x15 => (Op::Load(reg(a)?, i32::from(read(1)?) << 16), 2),
            0x71 | 0x77 => {
                let index = read(1)?;
                // 35c/3rc with zero argument words. Restrict the unused fields
                // to zero so malformed packed registers are never interpreted.
                if a != 0 || read(2)? != 0 {
                    return Err(bad(pc, "expected canonical zero-argument invoke-static"));
                }
                (Op::Invoke(index), 3)
            }
            0x90..=0x92 => {
                let bc = read(1)?;
                (
                    Op::Calculate(
                        math(opcode - 0x90),
                        reg(a)?,
                        reg(bc as u8)?,
                        reg((bc >> 8) as u8)?,
                    ),
                    2,
                )
            }
            0xb0..=0xb2 => {
                let dst = reg(a & 15)?;
                (
                    Op::Calculate(math(opcode - 0xb0), dst, dst, reg(a >> 4)?),
                    1,
                )
            }
            0xd0 => (
                Op::AddLiteral(reg(a & 15)?, reg(a >> 4)?, i32::from(read(1)? as i16)),
                2,
            ),
            0xd8 => {
                let bc = read(1)?;
                (
                    Op::AddLiteral(reg(a)?, reg(bc as u8)?, i32::from((bc >> 8) as i8)),
                    2,
                )
            }
            _ => {
                return Err(LinkedDexError::Unsupported {
                    ordinal,
                    pc,
                    opcode,
                });
            }
        };
        prior_invoke = matches!(op, Op::Invoke(_));
        result.push((pc, op));
        pc += width;
    }
    if !matches!(result.last(), Some((_, Op::Return(_)))) {
        return Err(bad(pc, "missing terminal return"));
    }
    Ok(result)
}

struct Method<'s> {
    bytes: &'s [u8],
    ordinal: u32,
    registers: u16,
    instructions: Program,
}

struct Run<'s, 'a> {
    set: &'s DexSet<'a>,
    methods: Vec<Method<'s>>,
    identities: HashMap<(String, String), usize>,
    links: HashMap<(u32, u16), usize>,
    decoded_units: usize,
    fuel: u64,
}
impl<'s, 'a> Run<'s, 'a> {
    fn new(set: &'s DexSet<'a>, budget: u64) -> Self {
        Self {
            set,
            methods: Vec::new(),
            identities: HashMap::new(),
            links: HashMap::new(),
            decoded_units: 0,
            fuel: budget.min(MAX_STEPS),
        }
    }

    fn open(&mut self, class: &str, name: &str) -> R<usize> {
        if class.len() > 1024 || name.len() > 1024 {
            return Err(LinkedDexError::Limit("method descriptor/name length"));
        }
        // The profile has just one signature, ()I. The package-local class
        // resolver requires a unique defining DEX, never the first ZIP hit.
        let key = (class.to_owned(), name.to_owned());
        if let Some(&id) = self.identities.get(&key) {
            return Ok(id);
        }
        if self.methods.len() >= MAX_METHODS {
            return Err(LinkedDexError::Limit("linked methods"));
        }
        let unit = self.set.resolve(class).map_err(LinkedDexError::ClassPath)?;
        let bytes = unit.bytes.as_ref();
        let ordinal = unit.ordinal;
        let DexMethod { registers, code } = find_linked_static_i32_method(bytes, class, name)
            .map_err(|error| LinkedDexError::Dex { ordinal, error })?;
        self.decoded_units = self
            .decoded_units
            .checked_add(code.len())
            .filter(|&n| n <= MAX_TOTAL_UNITS)
            .ok_or(LinkedDexError::Limit("total linked code units"))?;
        let instructions = validate(ordinal, registers, &code)?;
        let id = self.methods.len();
        self.methods.push(Method {
            bytes,
            ordinal,
            registers,
            instructions,
        });
        self.identities.insert(key, id);
        Ok(id)
    }

    fn target(&mut self, caller: usize, method_id: u16) -> R<usize> {
        let Method { bytes, ordinal, .. } = self.methods[caller];
        let key = (ordinal, method_id);
        if let Some(&id) = self.links.get(&key) {
            return Ok(id);
        }
        if self.links.len() >= MAX_LINKS {
            return Err(LinkedDexError::Limit("linked references"));
        }
        // A DEX method_id is meaningful only in its caller's DEX tables.
        // Translate it to class/name/()I _before_ loading another DEX.
        let reference = read_static_i32_reference(bytes, method_id)
            .map_err(|error| LinkedDexError::Dex { ordinal, error })?;
        let target = self.open(&reference.class, &reference.name)?;
        self.links.insert(key, target);
        Ok(target)
    }

    fn execute(&mut self, method: usize, depth: usize) -> R<i32> {
        let frame = &self.methods[method];
        let ordinal = frame.ordinal;
        let mut regs = vec![None; usize::from(frame.registers)];
        let mut pending = None;
        for cursor in 0..frame.instructions.len() {
            let (pc, op) = self.methods[method].instructions[cursor];
            if self.fuel == 0 {
                return Err(LinkedDexError::BudgetExhausted { ordinal, pc });
            }
            self.fuel -= 1;
            let previous_result = pending.take();
            let get = |r| {
                regs[usize::from(r)].ok_or(LinkedDexError::Uninitialized {
                    ordinal,
                    pc,
                    register: r,
                })
            };
            match op {
                Op::Nop => (),
                Op::Load(dst, v) => regs[usize::from(dst)] = Some(v),
                Op::Move(dst, src) => regs[usize::from(dst)] = Some(get(src)?),
                Op::Calculate(kind, dst, a, b) => {
                    let (a, b) = (get(a)?, get(b)?);
                    let v = match kind {
                        Math::Add => a.wrapping_add(b),
                        Math::Sub => a.wrapping_sub(b),
                        Math::Mul => a.wrapping_mul(b),
                    };
                    regs[usize::from(dst)] = Some(v);
                }
                Op::AddLiteral(dst, src, b) => {
                    regs[usize::from(dst)] = Some(get(src)?.wrapping_add(b))
                }
                Op::Invoke(index) => {
                    if depth >= MAX_DEPTH {
                        return Err(LinkedDexError::Limit("call depth"));
                    }
                    if self.fuel == 0 {
                        // Do not resolve or validate a callee if there is not
                        // enough global fuel to enter it.
                        return Err(LinkedDexError::BudgetExhausted { ordinal, pc });
                    }
                    let target = self.target(method, index)?;
                    pending = Some(self.execute(target, depth + 1)?);
                }
                Op::MoveResult(dst) => {
                    let v = previous_result.ok_or(LinkedDexError::BadCode {
                        ordinal,
                        pc,
                        reason: "no preceding call result",
                    })?;
                    regs[usize::from(dst)] = Some(v);
                }
                Op::Return(src) => return get(src),
            }
        }
        Err(LinkedDexError::BadCode {
            ordinal,
            pc: 0,
            reason: "no terminal return",
        })
    }
}

/// Run one method in the same fuel pool as every callee. Each executed opcode
/// consumes one unit, including invoke-static, move-result and return. No fuel
/// is reset on return. The bounded scalar verifier is not an APK signature or
/// general Android class verifier.
pub fn run_linked_static_i32(set: &DexSet<'_>, class: &str, name: &str, budget: u64) -> R<i32> {
    let mut run = Run::new(set, budget);
    let method = run.open(class, name)?;
    run.execute(method, 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    const APK: &[u8] = include_bytes!("../fixtures/cross-dex/cross-42.apk");

    #[test]
    fn validates_packed_calls_and_adjacent_scalar_results() {
        for invoke in [0x0071, 0x0077] {
            assert_eq!(
                validate(2, 1, &[invoke, 42, 0, 0x0a, 0x0f]).unwrap(),
                vec![
                    (0, Op::Invoke(42)),
                    (3, Op::MoveResult(0)),
                    (4, Op::Return(0))
                ],
            );
        }
        for malformed in [
            &[0x1071, 42, 0, 0x0a, 0x0f][..],
            &[0x0071, 42, 1, 0x0a, 0x0f],
            &[0x0071, 42, 0, 0, 0x0a, 0x0f],
            &[0x0071, 42, 0, 0x10a, 0x0f],
            &[0x0071, 42],
            &[0x0b, 0x0f],
            &[0x0f, 0x12],
            &[0x12],
        ] {
            assert!(validate(2, 1, malformed).is_err(), "{malformed:?}");
        }
    }

    #[test]
    fn exact_budget_is_shared_with_d8_secondary_dex() {
        let set = DexSet::load(APK).unwrap();
        let cls = "Lcom/example/cross/Entry;";
        assert_eq!(run_linked_static_i32(&set, cls, "answer", 5), Ok(42));
        for budget in 0..5 {
            assert!(matches!(
                run_linked_static_i32(&set, cls, "answer", budget),
                Err(LinkedDexError::BudgetExhausted { .. })
            ));
        }
    }

    #[test]
    fn recursion_hits_call_depth_before_running_out_of_fuel() {
        let set = DexSet::load(APK).unwrap();
        let mut run = Run::new(&set, MAX_DEPTH as u64 * 2);
        run.methods.push(Method {
            bytes: &[],
            ordinal: 1,
            registers: 1,
            instructions: validate(1, 1, &[0x71, 0, 0, 0x0a, 0x0f]).unwrap(),
        });
        run.links.insert((1, 0), 0);
        assert_eq!(run.execute(0, 1), Err(LinkedDexError::Limit("call depth")));
        assert_eq!(run.fuel, MAX_DEPTH as u64);
    }
}
