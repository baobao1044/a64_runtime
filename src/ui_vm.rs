//! Headless, side-effect-free Dalvik subset for one first-party TextView.
//! Exact framework IDs and validated string literals MUST come from this method's DEX.
//! A numeric guest reference is never a host address. No Android SDK/host calls.

use crate::dex::{LifecycleMethod, NativeUiReferences, UiReferences, UiSetters};
use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UiError {
    InvalidFrame,
    CodeSize,
    AmbiguousReferences,
    Incomplete,
    TrailingCode,
    Budget {
        pc: usize,
    },
    Truncated {
        pc: usize,
    },
    Unsupported {
        pc: usize,
        opcode: u8,
    },
    InvalidOperands {
        pc: usize,
    },
    UnexpectedReference {
        pc: usize,
    },
    InvalidRegister {
        pc: usize,
    },
    ProtectedArgument {
        pc: usize,
    },
    InvalidReceiver {
        pc: usize,
    },
    InvalidState {
        pc: usize,
    },
    StringLimit {
        pc: usize,
    },
    MissingMoveResult {
        pc: usize,
    },
    NativeCallFailed {
        pc: usize,
    },
    Resource {
        pc: usize,
        id: u32,
        cause: ResourceTextError,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResourceTextError {
    Table(crate::apk::ApkError),
    Resolve(crate::arsc_label::ArscLabelError),
    LookupLimit,
}

type ResourceLookup<'a> = &'a mut dyn FnMut(u32) -> Result<String, ResourceTextError>;

impl fmt::Display for UiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TextView VM: {self:?}")
    }
}
impl std::error::Error for UiError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UiText<'a> {
    Literal(&'a str),
    Decimal(i32),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Val<'a> {
    Unset,
    Activity,
    Bundle,
    View,
    Int(i32),
    Text(UiText<'a>),
}

#[derive(Clone, Copy)]
enum Pending {
    Int(i32),
    Object(i32), // The only accepted native-profile object result is formatted decimal text.
}

struct NativeMode<'a> {
    answer: u16,
    integer_to_string: u16,
    call: &'a mut dyn FnMut(u64) -> Option<(i32, u64)>,
    called: bool,
    formatted: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum NativeUiError<E> {
    Ui(UiError),
    Native(E),
}

/// Execute a straight-line onCreate(Bundle)V and return the text of the sole
/// attached and initialized TextView. Fuel counts guest instructions, not code units.
/// Only canonical 35c calls with two registers are accepted. Not a general Java VM.
pub fn run(
    method: &LifecycleMethod,
    refs: &UiReferences,
    super_on_create: u16,
    mut budget: u64,
) -> Result<String, UiError> {
    run_vm(method, refs, super_on_create, &mut budget, None, None)
}

pub(crate) fn run_preview(
    method: &LifecycleMethod,
    refs: &UiReferences<UiSetters>,
    super_on_create: u16,
    mut budget: u64,
    lookup: ResourceLookup<'_>,
) -> Result<String, UiError> {
    run_vm(
        method,
        refs,
        super_on_create,
        &mut budget,
        None,
        Some(lookup),
    )
}

/// Run the opt-in DEX/JNI TextView path. In this path no string literals are
/// accepted: the sole text value comes from converting the typed JNI result.
/// The callback receives the remaining fuel after retiring invoke-static, and
/// reports the precise cost of its nested DEX and ARM guest instructions.
pub(crate) fn run_jni_text<E>(
    method: &LifecycleMethod,
    refs: &NativeUiReferences,
    super_on_create: u16,
    budget: &mut u64,
    mut call: impl FnMut(u64) -> Result<(i32, u64), E>,
) -> Result<String, NativeUiError<E>> {
    let mut failure = None;
    let mut invoke = |fuel| match call(fuel) {
        Ok(value) => Some(value),
        Err(err) => {
            failure = Some(err);
            None
        }
    };
    let result = run_vm(
        method,
        &refs.ui,
        super_on_create,
        budget,
        Some(NativeMode {
            answer: refs.smoke_answer,
            integer_to_string: refs.integer_to_string,
            call: &mut invoke,
            called: false,
            formatted: false,
        }),
        None,
    );
    match failure {
        Some(err) => Err(NativeUiError::Native(err)),
        None => result.map_err(NativeUiError::Ui),
    }
}

fn run_vm<S: Copy + Into<UiSetters>>(
    method: &LifecycleMethod,
    refs: &UiReferences<S>,
    super_on_create: u16,
    budget: &mut u64,
    mut native: Option<NativeMode<'_>>,
    mut lookup: Option<ResourceLookup<'_>>,
) -> Result<String, UiError> {
    if method.incoming != 2 || !(2..=16).contains(&method.registers) {
        // Without move/range opcodes p0 and p1 must both fit a 35c nibble.
        return Err(UiError::InvalidFrame);
    }
    let code = &method.code;
    if code.is_empty() || code.len() > 4096 {
        return Err(UiError::CodeSize);
    }
    let setters = refs.set_text.into();
    let ids = [
        Some(super_on_create),
        Some(refs.textview_ctor),
        setters.chars,
        setters.resource,
        Some(refs.set_content_view),
    ];
    if ids
        .iter()
        .enumerate()
        .any(|(i, id)| id.is_some() && ids[..i].contains(id))
    {
        return Err(UiError::AmbiguousReferences);
    }
    if native.as_ref().is_some_and(|mode| {
        mode.answer == mode.integer_to_string
            || ids.contains(&Some(mode.answer))
            || ids.contains(&Some(mode.integer_to_string))
    }) {
        return Err(UiError::AmbiguousReferences);
    }

    let p0 = usize::from(method.registers) - 2;
    let p1 = p0 + 1;
    let mut regs = [Val::Unset; 16];
    regs[p0] = Val::Activity;
    regs[p1] = Val::Bundle;
    let (mut called_super, mut allocated, mut initialized, mut attached) =
        (false, false, false, false);
    let mut text = None;
    let mut pending = None;
    let mut pc = 0;
    while let Some(&first) = code.get(pc) {
        if *budget == 0 {
            return Err(UiError::Budget { pc });
        }
        *budget -= 1;
        let op = first as u8;
        if pending.is_some() && !matches!(op, 0x0a | 0x0c) {
            return Err(UiError::MissingMoveResult { pc });
        }
        match op {
            // Dalvik category-1 constants: 11n, 21s, 31i, 21h. In
            // particular a 31i resource ID is little-endian in two code units.
            0x12..=0x15 if setters.resource.is_some() && lookup.is_some() => {
                let dst = if op == 0x12 {
                    (first >> 8) & 0xf
                } else {
                    first >> 8
                } as usize;
                if dst >= usize::from(method.registers) {
                    return Err(UiError::InvalidRegister { pc });
                }
                if dst == p0 || (dst == p1 && !called_super) {
                    return Err(UiError::ProtectedArgument { pc });
                }
                let (value, width) = match op {
                    0x12 => ((first as i16 >> 12) as i32, 1),
                    0x13 => (
                        i32::from(*code.get(pc + 1).ok_or(UiError::Truncated { pc })? as i16),
                        2,
                    ),
                    0x14 => {
                        let lo = *code.get(pc + 1).ok_or(UiError::Truncated { pc })?;
                        let hi = *code.get(pc + 2).ok_or(UiError::Truncated { pc })?;
                        ((u32::from(hi) << 16 | u32::from(lo)) as i32, 3)
                    }
                    _ => (
                        i32::from(*code.get(pc + 1).ok_or(UiError::Truncated { pc })?) << 16,
                        2,
                    ),
                };
                regs[dst] = Val::Int(value);
                pc += width;
            }
            0x22 | 0x1a => {
                // new-instance vAA,type@BBBB; const-string vAA,string@BBBB
                let id = *code.get(pc + 1).ok_or(UiError::Truncated { pc })?;
                let dst = usize::from(first >> 8);
                if dst >= usize::from(method.registers) {
                    return Err(UiError::InvalidRegister { pc });
                }
                // The receiver keeps its Activity identity for the whole method.
                // After the validated super call the incoming Bundle is dead;
                // D8 can reuse its register as an ordinary typed local.
                if dst == p0 || (dst == p1 && !called_super) {
                    return Err(UiError::ProtectedArgument { pc });
                }
                if op == 0x22 {
                    if id != refs.textview_type {
                        return Err(UiError::UnexpectedReference { pc });
                    }
                    if allocated {
                        return Err(UiError::InvalidState { pc });
                    }
                    regs[dst] = Val::View;
                    allocated = true;
                } else {
                    if native.is_some() {
                        return Err(UiError::Unsupported { pc, opcode: op });
                    }
                    let mut matching = refs.strings.iter().filter(|(key, _)| *key == u32::from(id));
                    let (_, value) = matching.next().ok_or(UiError::UnexpectedReference { pc })?;
                    if matching.next().is_some() {
                        return Err(UiError::AmbiguousReferences);
                    }
                    if value.len() > 16 * 1024 {
                        return Err(UiError::StringLimit { pc });
                    }
                    regs[dst] = Val::Text(UiText::Literal(value.as_str()));
                }
                pc += 2;
            }
            0x71 if native.is_some() => {
                let mode = native.as_mut().unwrap(); // match guard ensures native profile
                let words = code.get(pc..pc + 3).ok_or(UiError::Truncated { pc })?;
                let id = words[1];
                let packed = words[2];
                if id == mode.answer {
                    // Canonical 35c invoke-static {}, method@BBBB.
                    if first >> 8 != 0 || packed != 0 {
                        return Err(UiError::InvalidOperands { pc });
                    }
                    if !called_super || mode.called {
                        return Err(UiError::InvalidState { pc });
                    }
                    if *budget == 0 {
                        return Err(UiError::Budget { pc });
                    }
                    let (value, used) =
                        (mode.call)(*budget).ok_or(UiError::NativeCallFailed { pc })?;
                    if used == 0 {
                        return Err(UiError::InvalidState { pc });
                    }
                    *budget = budget.checked_sub(used).ok_or(UiError::Budget { pc })?;
                    mode.called = true;
                    pending = Some(Pending::Int(value));
                } else if id == mode.integer_to_string {
                    // Canonical 35c invoke-static {vC}, method@BBBB.
                    if first >> 8 != 0x10 || packed >> 4 != 0 {
                        return Err(UiError::InvalidOperands { pc });
                    }
                    let arg = usize::from(packed);
                    if arg >= usize::from(method.registers) {
                        return Err(UiError::InvalidRegister { pc });
                    }
                    let Val::Int(value) = regs[arg] else {
                        return Err(UiError::InvalidOperands { pc });
                    };
                    if !mode.called || mode.formatted {
                        return Err(UiError::InvalidState { pc });
                    }
                    mode.formatted = true;
                    pending = Some(Pending::Object(value));
                } else {
                    return Err(UiError::UnexpectedReference { pc });
                }
                pc += 3;
            }
            0x0a | 0x0c if native.is_some() => {
                let dst = usize::from(first >> 8);
                if dst >= usize::from(method.registers) {
                    return Err(UiError::InvalidRegister { pc });
                }
                if dst == p0 || (dst == p1 && !called_super) {
                    return Err(UiError::ProtectedArgument { pc });
                }
                let result = pending.take().ok_or(UiError::InvalidState { pc })?;
                regs[dst] = match (op, result) {
                    (0x0a, Pending::Int(value)) => Val::Int(value),
                    (0x0c, Pending::Object(value)) => Val::Text(UiText::Decimal(value)),
                    _ => return Err(UiError::InvalidOperands { pc }),
                };
                pc += 1;
            }
            0x6e..=0x70 => {
                let words = code.get(pc..pc + 3).ok_or(UiError::Truncated { pc })?;
                let id = words[1];
                let packed = words[2];
                // First high byte A|G, last word F|E|D|C. Arity=2; unused G,E,F=0.
                if first >> 8 != 0x20 || packed >> 8 != 0 {
                    return Err(UiError::InvalidOperands { pc });
                }
                let recv = usize::from(packed & 0xf);
                let arg = usize::from((packed >> 4) & 0xf);
                if recv >= usize::from(method.registers) || arg >= usize::from(method.registers) {
                    return Err(UiError::InvalidRegister { pc });
                }
                match (op, id) {
                    (0x6f, id) if id == super_on_create => {
                        if recv != p0 || arg != p1 {
                            return Err(UiError::InvalidReceiver { pc });
                        }
                        if called_super {
                            return Err(UiError::InvalidState { pc });
                        }
                        if regs[recv] != Val::Activity || regs[arg] != Val::Bundle {
                            return Err(UiError::InvalidReceiver { pc });
                        }
                        called_super = true;
                    }
                    (0x70, id) if id == refs.textview_ctor => {
                        if regs[recv] != Val::View || arg != p0 {
                            return Err(UiError::InvalidReceiver { pc });
                        }
                        if !allocated || initialized {
                            return Err(UiError::InvalidState { pc });
                        }
                        initialized = true;
                    }
                    (0x6e, id) if Some(id) == setters.chars || Some(id) == setters.resource => {
                        if regs[recv] != Val::View {
                            return Err(UiError::InvalidReceiver { pc });
                        }
                        if !initialized {
                            return Err(UiError::InvalidState { pc });
                        }
                        text = Some(if Some(id) == setters.resource {
                            let Val::Int(raw_id) = regs[arg] else {
                                return Err(UiError::InvalidOperands { pc });
                            };
                            let id = raw_id as u32;
                            let resolve =
                                lookup.as_mut().ok_or(UiError::UnexpectedReference { pc })?;
                            // Resolve on invocation, not at return: an earlier bad
                            // resource must fail even if the guest later replaces it.
                            let value =
                                resolve(id).map_err(|cause| UiError::Resource { pc, id, cause })?;
                            if value.len() > 16 * 1024 {
                                return Err(UiError::StringLimit { pc });
                            }
                            value
                        } else {
                            match (native.is_some(), regs[arg]) {
                                (false, Val::Text(UiText::Literal(value))) => value.to_owned(),
                                (true, Val::Text(UiText::Decimal(value))) => value.to_string(),
                                _ => return Err(UiError::InvalidOperands { pc }),
                            }
                        });
                    }
                    (0x6e, id) if id == refs.set_content_view => {
                        if recv != p0 || regs[arg] != Val::View {
                            return Err(UiError::InvalidReceiver { pc });
                        }
                        if !called_super || !initialized {
                            return Err(UiError::InvalidState { pc });
                        }
                        attached = true;
                    }
                    _ => return Err(UiError::UnexpectedReference { pc }),
                }
                pc += 3;
            }
            0x0e => {
                if first != 0x000e {
                    return Err(UiError::InvalidOperands { pc });
                }
                if pc + 1 != code.len() {
                    return Err(UiError::TrailingCode);
                }
                if !attached {
                    return Err(UiError::Incomplete);
                }
                return text.ok_or(UiError::Incomplete);
            }
            _ => return Err(UiError::Unsupported { pc, opcode: op }),
        }
    }
    if pending.is_some() {
        return Err(UiError::MissingMoveResult { pc });
    }
    Err(UiError::Incomplete)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> (LifecycleMethod, UiReferences) {
        (
            LifecycleMethod {
                registers: 4,
                incoming: 2,
                code: vec![
                    0x206f, 10, 0x32, // invoke-super p0=v2, p1=v3
                    0x0022, 20, // new-instance v0
                    0x2070, 11, 0x20, // ctor(v0,p0)
                    0x011a, 30, // const-string v1
                    0x206e, 12, 0x10, // setText(v0,v1)
                    0x206e, 13, 0x02, // setContentView(p0,v0)
                    0x000e,
                ],
            },
            UiReferences {
                textview_type: 20,
                textview_ctor: 11,
                set_text: 12,
                set_content_view: 13,
                strings: vec![
                    (30, "Hello, trái đất!".into()),
                    (31, "Different literal".into()),
                ],
            },
        )
    }

    fn resource_fixture() -> (LifecycleMethod, UiReferences<UiSetters>) {
        let (mut m, refs) = fixture();
        m.code.splice(8..10, [0x0114, 1, 0x7f01]); // 31i const v1, #0x7f010001
        m.code[12] = 17;
        let u = UiReferences {
            textview_type: refs.textview_type,
            textview_ctor: refs.textview_ctor,
            set_text: UiSetters {
                chars: Some(refs.set_text),
                resource: Some(17),
            },
            set_content_view: refs.set_content_view,
            strings: refs.strings,
        };
        (m, u)
    }

    #[test]
    fn integer_setter_uses_runtime_register_and_charges_one_instruction_per_const() {
        for (words, expected) in [
            (vec![0x0114, 1, 0x7f01], 0x7f01_0001),
            (vec![0x0114, 0xabcd, 0xfedc], 0xfedc_abcd),
            (vec![0x0115, 0x7f01], 0x7f01_0000),
            (vec![0x0113, 0xfffc], (-4_i32) as u32),
            (vec![0xd112], (-3_i32) as u32),
        ] {
            let (mut m, u) = resource_fixture();
            m.code.splice(8..11, words);
            let mut seen = Vec::new();
            let mut lookup = |id| {
                seen.push(id);
                Ok(format!("value at {id:08x}"))
            };
            assert_eq!(
                run_preview(&m, &u, 10, 7, &mut lookup).unwrap(),
                format!("value at {expected:08x}")
            );
            assert_eq!(seen, [expected]);
            let last_pc = m.code.len() - 1;
            assert_eq!(
                run_preview(&m, &u, 10, 6, &mut |_| Ok(String::new())),
                Err(UiError::Budget { pc: last_pc })
            );
        }
    }

    #[test]
    fn overloads_and_bad_operands_never_trigger_a_table_lookup() {
        let never_resolve =
            |_| -> Result<String, ResourceTextError> { panic!("unexpected resource lookup") };
        let (mut m, u) = resource_fixture();
        m.code[12] = 12; // CharSequence setter fed a correctly decoded int
        assert_eq!(
            run_preview(&m, &u, 10, 7, &mut { never_resolve }),
            Err(UiError::InvalidOperands { pc: 11 })
        );
        let (mut m, u) = resource_fixture();
        m.code.splice(8..11, [0x011a, 30]); // resource setter fed a DEX string
        assert_eq!(
            run_preview(&m, &u, 10, 7, &mut { never_resolve }),
            Err(UiError::InvalidOperands { pc: 10 })
        );
        for (at, word, err) in [
            (8, 0x0414, UiError::InvalidRegister { pc: 8 }),
            (8, 0x0214, UiError::ProtectedArgument { pc: 8 }),
            (12, 12345, UiError::UnexpectedReference { pc: 11 }),
            (13, 0x11, UiError::InvalidReceiver { pc: 11 }),
        ] {
            let (mut m, u) = resource_fixture();
            m.code[at] = word;
            assert_eq!(run_preview(&m, &u, 10, 7, &mut { never_resolve }), Err(err));
        }
        let (mut m, u) = resource_fixture();
        m.code.truncate(10);
        assert_eq!(
            run_preview(&m, &u, 10, 7, &mut { never_resolve }),
            Err(UiError::Truncated { pc: 8 })
        );
    }

    #[test]
    fn invalid_resource_is_not_silently_replaced_or_treated_as_decimal_text() {
        let (mut m, u) = resource_fixture();
        // Valid literal update follows the failing resource setter.
        m.code.splice(14..14, [0x011a, 31, 0x206e, 12, 0x10]);
        let cause = ResourceTextError::Resolve(crate::arsc_label::ArscLabelError::NotFound);
        assert_eq!(
            run_preview(&m, &u, 10, 9, &mut |_| Err(cause)),
            Err(UiError::Resource {
                pc: 11,
                id: 0x7f01_0001,
                cause
            })
        );
        // With a valid lookup, execute both overloads and display the last setter.
        assert_eq!(
            run_preview(&m, &u, 10, 9, &mut |_| Ok("resource".into())).unwrap(),
            "Different literal"
        );
    }

    fn jni_fixture() -> (LifecycleMethod, NativeUiReferences) {
        let (mut method, ui) = fixture();
        method.code = vec![
            0x206f, 10, 0x32, // invoke-super p0,p1
            0x0322, 20, // reuse p1 for TextView
            0x2070, 11, 0x23, // TextView(p1,p0)
            0x0071, 14, 0,      // invoke-static Smoke.answer()
            0x000a, // move-result v0 (int)
            0x1071, 15, 0,      // invoke-static Integer.toString(v0)
            0x000c, // move-result-object v0 (text)
            0x206e, 12, 0x03, // setText(p1,v0)
            0x206e, 13, 0x32, // setContentView(p0,p1)
            0x000e,
        ];
        (
            method,
            NativeUiReferences {
                ui,
                smoke_answer: 14,
                integer_to_string: 15,
            },
        )
    }

    #[test]
    fn jni_text_comes_from_the_returned_int_and_charges_exact_nested_fuel() {
        let (method, refs) = jni_fixture();
        for value in [42i32, -17, i32::MIN] {
            let mut budget = 26;
            let text = run_jni_text(&method, &refs, 10, &mut budget, |remaining| {
                assert_eq!(remaining, 22);
                Ok::<_, ()>((value, 16))
            })
            .unwrap();
            assert_eq!(text, value.to_string());
            assert_eq!(budget, 0);
        }
        assert_eq!(
            run_jni_text(&method, &refs, 10, &mut 25, |_| Ok::<_, ()>((42, 16))),
            Err(NativeUiError::Ui(UiError::Budget { pc: 22 })),
        );
        assert_eq!(
            run_jni_text(&method, &refs, 10, &mut 4, |_| -> Result<_, ()> {
                panic!("callback invoked with no fuel")
            }),
            Err(NativeUiError::Ui(UiError::Budget { pc: 8 })),
        );
        assert_eq!(
            run_jni_text(&method, &refs, 10, &mut 26, |_| Ok::<_, ()>((42, 23))),
            Err(NativeUiError::Ui(UiError::Budget { pc: 8 })),
        );
        assert_eq!(
            run_jni_text(&method, &refs, 10, &mut 26, |_| Ok::<_, ()>((42, 0))),
            Err(NativeUiError::Ui(UiError::InvalidState { pc: 8 })),
        );
        assert_eq!(
            run_jni_text(&method, &refs, 10, &mut 26, |_| Err("guest native fault")),
            Err(NativeUiError::Native("guest native fault")),
        );
    }

    #[test]
    fn jni_moves_are_immediate_typed_and_literals_cannot_supply_text() {
        for (word, replacement, expected) in [
            (
                8,
                0x001a,
                UiError::Unsupported {
                    pc: 8,
                    opcode: 0x1a,
                },
            ),
            (11, 0x000c, UiError::InvalidOperands { pc: 11 }),
            (11, 0x000e, UiError::MissingMoveResult { pc: 11 }),
            (13, 99, UiError::UnexpectedReference { pc: 12 }),
            (14, 1, UiError::InvalidOperands { pc: 12 }),
            (15, 0x000a, UiError::InvalidOperands { pc: 15 }),
            (15, 0x020c, UiError::ProtectedArgument { pc: 15 }),
        ] {
            let (mut method, refs) = jni_fixture();
            method.code[word] = replacement;
            assert_eq!(
                run_jni_text(&method, &refs, 10, &mut 26, |_| Ok::<_, ()>((42, 16))),
                Err(NativeUiError::Ui(expected)),
                "changed instruction word {word}",
            );
        }
    }

    #[test]
    fn output_is_guest_data_and_fuel_counts_instructions() {
        let (mut m, r) = fixture();
        assert_eq!(run(&m, &r, 10, 7).unwrap(), "Hello, trái đất!");
        assert_eq!(run(&m, &r, 10, 6), Err(UiError::Budget { pc: 16 }));
        m.code[9] = 31;
        assert_eq!(run(&m, &r, 10, 7).unwrap(), "Different literal");
    }
    #[test]
    fn dead_bundle_slot_can_hold_a_view_or_a_string() {
        let (mut m, r) = fixture();
        // Three-register D8-like allocation: p0=v1, p1=v2, scratch v0.
        m.registers = 3;
        m.code = vec![
            0x206f, 10, 0x21, // invoke-super p0,p1
            0x0222, 20, // new-instance p1
            0x2070, 11, 0x12, // ctor(p1,p0)
            0x001a, 31, // const-string v0
            0x206e, 12, 0x02, // setText(p1,v0)
            0x206e, 13, 0x21, // setContentView(p0,p1)
            0x000e,
        ];
        assert_eq!(run(&m, &r, 10, 7).unwrap(), "Different literal");
        assert_eq!(run(&m, &r, 10, 6), Err(UiError::Budget { pc: 16 }));

        let (mut m, r) = fixture();
        m.code[8] = 0x031a; // const-string p1
        m.code[9] = 31;
        m.code[12] = 0x30; // setText(v0,p1)
        assert_eq!(run(&m, &r, 10, 7).unwrap(), "Different literal");
    }
    #[test]
    fn receiver_and_bundle_stay_protected_at_their_required_points() {
        for operation in [[0x0322, 20], [0x031a, 31]] {
            let (mut m, r) = fixture();
            m.code.splice(0..0, operation);
            assert_eq!(
                run(&m, &r, 10, 8),
                Err(UiError::ProtectedArgument { pc: 0 })
            );
        }
        let (mut m, r) = fixture();
        m.code[3] = 0x0222; // clobber p0 after super
        assert_eq!(
            run(&m, &r, 10, 7),
            Err(UiError::ProtectedArgument { pc: 3 })
        );

        let (mut m, r) = fixture();
        m.code[8] = 0x031a; // reuse p1, then attempt a second super call
        m.code.splice(10..10, [0x206f, 10, 0x32]);
        assert_eq!(run(&m, &r, 10, 8), Err(UiError::InvalidState { pc: 10 }));

        let (mut m, r) = fixture();
        m.code[8] = 0x031a; // p1 now holds Text, not View
        m.code[12] = 0x33; // improperly use Text as setText receiver
        assert_eq!(run(&m, &r, 10, 7), Err(UiError::InvalidReceiver { pc: 10 }));
    }
    #[test]
    fn rejects_bad_format_refs_registers_or_receiver_identity() {
        for (ix, w) in [
            (0, 0x106f),
            (0, 0x216f),
            (0, 0x2070),
            (1, 11),
            (2, 0x23),
            (2, 0x132),
            (2, 0x42),
            (3, 0x0222),
            (3, 0x0422),
            (4, 999),
            (5, 0x206e),
            (7, 0x21),
            (7, 0x30),
            (8, 0x031a),
            (9, 99),
            (11, 13),
            (12, 0x00),
            (12, 0x12),
            (14, 12),
            (15, 0x20),
            (16, 0x010e),
            (16, 0xffff),
        ] {
            let (mut m, r) = fixture();
            m.code[ix] = w;
            assert!(
                run(&m, &r, 10, 7).is_err(),
                "accepted index {ix}, word {w:04x}"
            );
        }
    }
    #[test]
    fn rejects_partial_lifecycle_or_extra_code() {
        let (m, r) = fixture();
        for len in 0..m.code.len() {
            let cut = LifecycleMethod {
                registers: m.registers,
                incoming: m.incoming,
                code: m.code[..len].into(),
            };
            assert!(run(&cut, &r, 10, 100).is_err(), "accepted prefix {len}");
        }
        for range in [0..3, 3..5, 5..8, 8..10, 10..13, 13..16] {
            let (mut partial, r) = fixture();
            partial.code.drain(range.clone());
            assert!(
                run(&partial, &r, 10, 32).is_err(),
                "accepted missing {range:?}"
            );
        }
        let (mut m, r) = fixture();
        m.code.push(0);
        assert_eq!(run(&m, &r, 10, 7), Err(UiError::TrailingCode));
    }
    #[test]
    fn rejects_ambiguous_or_oversized_literals_and_unsupported_frames() {
        let (mut m, mut r) = fixture();
        r.strings.push((30, "ambiguous".into()));
        assert_eq!(run(&m, &r, 10, 7), Err(UiError::AmbiguousReferences));
        r.strings.pop();
        r.strings[0].1 = "x".repeat(16 * 1024 + 1);
        assert!(matches!(
            run(&m, &r, 10, 7),
            Err(UiError::StringLimit { .. })
        ));
        m.incoming = 1;
        assert_eq!(run(&m, &r, 10, 7), Err(UiError::InvalidFrame));
        m.incoming = 2;
        m.registers = 17;
        assert_eq!(run(&m, &r, 10, 7), Err(UiError::InvalidFrame));
        m.registers = 4;
        r.set_text = r.set_content_view;
        assert_eq!(run(&m, &r, 10, 7), Err(UiError::AmbiguousReferences));
    }
    #[test]
    fn real_updates_to_an_attached_view_are_visible() {
        let (mut m, r) = fixture();
        m.code.splice(16..16, [0x011a, 31, 0x206e, 12, 0x10]);
        assert_eq!(run(&m, &r, 10, 9).unwrap(), "Different literal");
    }
}
