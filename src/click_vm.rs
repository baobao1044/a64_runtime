//! Typed lowering of the complete, exact D8 Button listener fixture. No general
//! Dalvik dispatch, Android services, native calls, or effects outside guest state.

use crate::dex::{ClickReferences, LifecycleMethod};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stage {
    OnCreate,
    OnClick,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClickError {
    AmbiguousReferences,
    InvalidFrame(Stage),
    CodeLength(Stage),
    UnexpectedWord { stage: Stage, pc: usize },
    Budget { stage: Stage, pc: usize },
    InvalidState,
}

impl fmt::Display for ClickError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Button fixture: {self:?}")
    }
}
impl std::error::Error for ClickError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ViewId(u32);

/// Session-local guest fields and view identities. No external references, I/O,
/// or host object identity; this state can be copied for transaction staging.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ClickState {
    button_field: ViewId,
    listener_view: ViewId,
    attached_view: ViewId,
    count: i32,
    label: i32,
}

impl ClickState {
    pub(crate) fn registered_view(&self) -> u32 {
        self.listener_view.0
    }
    pub(crate) fn label(&self) -> String {
        self.label.to_string()
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ClickProgram {
    // Created only after checking every word of both methods and their frame.
    _verified: (),
}

fn verify_method(
    method: &LifecycleMethod,
    stage: Stage,
    expected: &[u16],
) -> Result<(), ClickError> {
    if method.registers != 3 || method.incoming != 2 {
        return Err(ClickError::InvalidFrame(stage));
    }
    if method.code.len() != expected.len() {
        return Err(ClickError::CodeLength(stage));
    }
    for (pc, (&word, &want)) in method.code.iter().zip(expected).enumerate() {
        if word != want {
            return Err(ClickError::UnexpectedWord { stage, pc });
        }
    }
    Ok(())
}

struct Fuel {
    stage: Stage,
    remaining: u64,
    retired: u64,
}
impl Fuel {
    fn new(stage: Stage, budget: u64) -> Self {
        Self {
            stage,
            remaining: budget,
            retired: 0,
        }
    }

    fn step(&mut self, pc: usize) -> Result<(), ClickError> {
        self.remaining = self.remaining.checked_sub(1).ok_or(ClickError::Budget {
            stage: self.stage,
            pc,
        })?;
        self.retired += 1;
        Ok(())
    }
}

impl ClickProgram {
    /// The DEX reader resolves each ID to the precise class/name/prototype and
    /// fixture declarations. Verify the full method bodies here, including the
    /// taken target, untaken early return, and unreachable or trailing bytes.
    pub(crate) fn verify(refs: &ClickReferences) -> Result<Self, ClickError> {
        let methods = [
            refs.activity.super_ctor,
            refs.activity.super_on_create,
            refs.button_ctor,
            refs.set_text,
            refs.set_on_click_listener,
            refs.set_content_view,
            refs.integer_to_string,
            refs.on_click_id,
        ];
        if refs.button_field == refs.count_field
            || methods
                .iter()
                .enumerate()
                .any(|(i, id)| methods[..i].contains(id))
        {
            return Err(ClickError::AmbiguousReferences);
        }

        verify_method(
            &refs.activity.on_create,
            Stage::OnCreate,
            &[
                0x206f,
                refs.activity.super_on_create,
                0x0021, // super.onCreate(p0,p1)
                0x0222,
                refs.button_type, // new-instance p1, Button
                0x2070,
                refs.button_ctor,
                0x0012, // Button.<init>(p1,p0)
                0x125b,
                refs.button_field, // iput-object p1,p0, button
                0x001a,
                refs.zero_string, // const-string v0, "0"
                0x206e,
                refs.set_text,
                0x0002, // setText(p1,v0)
                0x206e,
                refs.set_on_click_listener,
                0x0012, // setOnClickListener(p1,p0)
                0x206e,
                refs.set_content_view,
                0x0021, // setContentView(p0,p1)
                0x000e,
            ],
        )?;

        verify_method(
            &refs.on_click,
            Stage::OnClick,
            &[
                0x1054,
                refs.button_field, // iget-object v0,p0, button
                0x0232,
                3,      // if-eq p1,v0,+3  (from pc 2 to pc 5)
                0x000e, // mismatched view returns at pc 4
                0x1252,
                refs.count_field, // iget p1,p0, count
                0x02d8,
                0x0102, // add-int/lit8 p1,p1,1
                0x1259,
                refs.count_field, // iput p1,p0, count
                0x1071,
                refs.integer_to_string,
                0x0002, // Integer.toString(p1)
                0x020c, // move-result-object p1
                0x206e,
                refs.set_text,
                0x0020, // setText(v0,p1)
                0x000e,
            ],
        )?;
        Ok(Self { _verified: () })
    }

    /// Run the verified onCreate after the caller separately runs the Activity
    /// constructor. On failure there is no returned state or label to publish.
    pub(crate) fn start(&self, budget: u64) -> Result<(ClickState, u64), ClickError> {
        let mut fuel = Fuel::new(Stage::OnCreate, budget);

        // The typed lowering below retires one verified Dalvik instruction at
        // each marked PC. All effects are local to this newly created Activity.
        fuel.step(0)?; // modeled super.onCreate(original Bundle)
        fuel.step(3)?;
        let allocated = ViewId(1); // only allocated guest button, never a host handle
        fuel.step(5)?;
        let initialized = allocated;
        fuel.step(8)?;
        let button_field = initialized;
        fuel.step(10)?;
        let initial_text = 0; // const-string whose resolved contents are exactly "0"
        fuel.step(12)?;
        let label = initial_text; // Button.setText
        fuel.step(15)?;
        let listener_view = allocated; // register the Activity itself on the Button
        fuel.step(18)?;
        let attached_view = allocated; // Activity.setContentView(Button)
        fuel.step(21)?;

        Ok((
            ClickState {
                button_field,
                listener_view,
                attached_view,
                count: 0, // Dalvik instance default initialization
                label,
            },
            fuel.retired,
        ))
    }

    /// Run the verified onClick using only a staged copy of this Activity's
    /// state. Even exhaustion at the final RET cannot change the caller's state.
    pub(crate) fn on_click(
        &self,
        state: &mut ClickState,
        view: u32,
        budget: u64,
    ) -> Result<(String, u64), ClickError> {
        if state.button_field.0 == 0
            || state.button_field != state.listener_view
            || state.button_field != state.attached_view
        {
            return Err(ClickError::InvalidState);
        }
        let mut fuel = Fuel::new(Stage::OnClick, budget);
        let mut staged = *state;

        fuel.step(0)?;
        let v0 = staged.button_field; // iget-object from this Activity
        fuel.step(2)?;
        if ViewId(view) != v0 {
            fuel.step(4)?;
            return Ok((staged.label(), fuel.retired));
        }
        fuel.step(5)?;
        let v2 = staged.count; // iget from this Activity
        fuel.step(7)?;
        let v2 = v2.wrapping_add(1); // Dalvik add-int/lit8
        fuel.step(9)?;
        staged.count = v2; // iput only to the scratch instance
        fuel.step(11)?;
        let decimal = v2; // typed result of Integer.toString(I)
        fuel.step(14)?;
        let text = decimal; // move-result-object, decimal text is produced on output
        fuel.step(15)?;
        staged.label = text; // verified Button.setText(v0, text)
        fuel.step(18)?;

        let label = staged.label();
        *state = staged;
        Ok((label, fuel.retired))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dex::find_click_references;

    fn refs() -> ClickReferences {
        find_click_references(
            include_bytes!("../fixtures/signed_click/classes.dex"),
            "Lcom/example/clickfixture/MainActivity;",
        )
        .unwrap()
    }

    #[test]
    fn actual_d8_listener_uses_exact_start_click_and_mismatch_fuel() {
        let program = ClickProgram::verify(&refs()).unwrap();
        assert_eq!(
            program.start(8),
            Err(ClickError::Budget {
                stage: Stage::OnCreate,
                pc: 21
            })
        );
        let (mut state, steps) = program.start(9).unwrap();
        assert_eq!(steps, 9);
        assert_eq!(state.label(), "0");
        let button = state.registered_view();
        let snapshot = state;
        assert_eq!(
            program.on_click(&mut state, button + 1, 2),
            Err(ClickError::Budget {
                stage: Stage::OnClick,
                pc: 4
            })
        );
        assert_eq!(state, snapshot);
        assert_eq!(
            program.on_click(&mut state, button + 1, 3),
            Ok(("0".into(), 3))
        );
        assert_eq!(state, snapshot);
        assert_eq!(
            program.on_click(&mut state, button, 8),
            Err(ClickError::Budget {
                stage: Stage::OnClick,
                pc: 18
            })
        );
        assert_eq!(state, snapshot);
        assert_eq!(program.on_click(&mut state, button, 9), Ok(("1".into(), 9)));
        let snapshot = state;
        assert_eq!(
            program.on_click(&mut state, button + 1, 3),
            Ok(("1".into(), 3))
        );
        assert_eq!(state, snapshot);
        assert_eq!(program.on_click(&mut state, button, 9), Ok(("2".into(), 9)));
    }

    #[test]
    fn rejects_missing_registration_wrong_identity_branch_and_hidden_code() {
        let mut data = refs();
        data.activity.on_create.code[16] = data.set_text;
        assert!(matches!(
            ClickProgram::verify(&data),
            Err(ClickError::UnexpectedWord {
                stage: Stage::OnCreate,
                pc: 16
            })
        ));
        let mut data = refs();
        data.on_click.code[3] = 2;
        assert!(matches!(
            ClickProgram::verify(&data),
            Err(ClickError::UnexpectedWord {
                stage: Stage::OnClick,
                pc: 3
            })
        ));
        let mut data = refs();
        data.on_click.code.push(0x000e);
        assert!(matches!(
            ClickProgram::verify(&data),
            Err(ClickError::CodeLength(Stage::OnClick))
        ));
    }

    #[test]
    fn java_int_wraps_without_crossing_session_boundaries() {
        let program = ClickProgram::verify(&refs()).unwrap();
        let (mut state, _) = program.start(9).unwrap();
        let (other, _) = program.start(9).unwrap();
        let view = state.registered_view();
        state.count = i32::MAX;
        state.label = i32::MAX;
        assert_eq!(
            program.on_click(&mut state, view, 9),
            Ok((i32::MIN.to_string(), 9))
        );
        assert_eq!(other.count, 0);
        assert_eq!(other.label(), "0");
    }
}
