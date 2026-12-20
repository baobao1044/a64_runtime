//! Signed click probe backed by the common DEX decoder, unlike the original
//! byte-template click pilot. This is still a narrow modeled UI subset.
use crate::{
    activity_session::{ActivitySession, ClickOutcome, Life},
    click_generic_vm::{ClickProgram, ClickState},
    lifecycle_vm,
    signed_click::open_click_refs,
};

const CTOR_STEPS: u64 = 2;

#[derive(Debug)]
pub struct SignedClickGeneral {
    program: ClickProgram,
    session: ActivitySession<ClickState>,
    startup_steps: u64,
    view: u32,
}

impl SignedClickGeneral {
    pub fn launch(apk_bytes: &[u8], budget: u64) -> Result<Self, String> {
        let refs = open_click_refs(apk_bytes)?;
        let program =
            ClickProgram::verify(&refs).map_err(|e| format!("verify generic click: {e:?}"))?;
        lifecycle_vm::run(
            lifecycle_vm::Phase::Constructor,
            refs.activity.constructor.registers,
            refs.activity.constructor.incoming,
            &refs.activity.constructor.code,
            refs.activity.super_ctor,
            budget,
        )
        .map_err(|e| format!("constructor: {e:?}"))?;
        let remaining = budget
            .checked_sub(CTOR_STEPS)
            .ok_or("constructor fuel exhausted")?;
        let (state, used) = program
            .start(remaining)
            .map_err(|e| format!("start generic click: {e:?}"))?;
        let view = state.registered_view();
        let label = state.label();
        let session =
            ActivitySession::start(state, view, label).map_err(|e| format!("session: {e:?}"))?;
        let startup_steps = CTOR_STEPS
            .checked_add(used)
            .ok_or("startup fuel overflow")?;
        Ok(Self {
            program,
            session,
            startup_steps,
            view,
        })
    }

    pub fn view(&self) -> u32 {
        self.view
    }
    pub fn startup_steps(&self) -> u64 {
        self.startup_steps
    }
    pub fn label(&self) -> &str {
        self.session.label()
    }
    pub fn life(&self) -> Life {
        self.session.life()
    }
    pub fn pause(&mut self) {
        self.session.pause();
    }
    pub fn resume(&mut self) {
        self.session.resume();
    }
    pub fn click(&mut self, view: u32, budget: u64) -> Result<ClickOutcome, String> {
        let program = &self.program;
        self.session
            .click(view, budget, |state, view, fuel| {
                program.on_click(state, view, fuel)
            })
            .map_err(|e| format!("generic click: {e:?}"))
    }
}
